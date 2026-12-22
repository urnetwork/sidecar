//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The seam through which a test world's rooms stand in for the enrolled import provider (§43.9): what reserves an
// import's subject, opens its new room for setup and answers for it while it runs. A deployment supplies that provider
// and none does yet, so everything before and after it is the product's own. No release build has this file.

package sidecar

import (
	"context"
	"net/netip"
	"net/url"
	"testing"
)

// The private values the provider and the owner pass each other, by name for a world outside this package.
type (
	ProgramImportBindingForTest    = programImportBinding
	ProgramImportProtectionForTest = programImportProtection
	ProgramImportBranchForTest     = programImportBranch
	ProgramPullProposalForTest     = programPullProposal
	ProgramPullViewForTest         = programPullView
	ProgramPullPermitForTest       = programPullPermit
)

// The provider's room image: its payload root, which RoomImage must answer too, and the skills it ships.
type ProgramImportImageForTest struct {
	Root     ProgramSha256
	Skills   []string
	Switches []ProgramImportSwitchesForTest
}

// The switches reviewed for one source at one digest.
type ProgramImportSwitchesForTest struct {
	Source   string
	Digest   ProgramSha256
	Switches []ProgramImportSwitch
}

// The exclusive subject one approved Get reserves.
type ProgramImportClaimForTest struct {
	NetworkId Id
	MemberId  Id
	DeviceId  Id
	EnclaveId Id
	// The billing agent, which outlives the enclave across updates.
	AgentId       Id
	EffectKey     ProgramSha256
	BudgetNanoUsd uint64
	Image         ProgramSha256
	// Zero for a first Get.
	PreviousEntryId Id
}

// A reserved subject until its installation is signed.
type ProgramImportLeaseForTest interface {
	SetupGuest(ctx context.Context, target EnclaveLifecycleTarget) (ProgramImportEnclave, error)
	Rollback(ctx context.Context) error
}

// What the provider observes of one incarnation. Each fact absent here is one the owner refuses to assume.
type ProgramImportObservationForTest struct {
	Target         EnclaveLifecycleTarget
	MemberId       Id
	BillingAgentId Id
	Snapshot       ProgramSha256
	Seal           ProgramSha256
	// Changes with the session, the holds and the state.
	Revision Id
	// The UTC month the holds are of.
	Period string
	// The provider's amounts held by call. Nil is unknown.
	HoldNanoUsds map[Id]uint64
	Uncertain    bool
	Restored     bool
	Tainted      bool
	GatewayOnly  bool
	Failure      string
	Agent        HarnessManageAgent
	Commands     map[string]string
	// The egress mode in force at the guest. Empty is unknown.
	Egress EnclaveEgressMode
}

// The hooks a provider calls before a turn and for an authenticated send to a stopped import.
type ProgramImportPaymentsForTest struct {
	Check func(ctx context.Context) error
	// A person's own start.
	WakeByPerson func(ctx context.Context) error
	// One send of the run whose live call holds tools. The first call files the start's approval and answers its
	// ApprovalPendingError. The same send, made again once the person has decided, spends the decision.
	WakeByRun func(tools *EnclaveTools) func(ctx context.Context) error
}

// One repository as the provider's git endpoint proves it.
type ProgramImportRepositoryForTest interface {
	Protection(ctx context.Context, ref string) (*ProgramImportProtectionForTest, error)
	// Answers the run's branch, the connection its pull request would use, zero for none, and the model names whose
	// attribution lines are stripped.
	Branch(ctx context.Context, run ProgramImportExecution, ref string, tip EvsGitOid) (*ProgramImportBranchForTest, Id, []string, error)
	Stage(ctx context.Context, oldTip EvsGitOid, proposal ProgramPullProposalForTest, commits [][]byte) error
	Read(ctx context.Context, proposal ProgramPullProposalForTest) (*ProgramPullViewForTest, error)
	Push(ctx context.Context, proposal ProgramPullProposalForTest, permit ProgramPullPermitForTest) error
}

// A world's rooms, each method the provider's of the same meaning.
type ProgramImportRoomsForTest interface {
	ImportImage() *ProgramImportImageForTest
	ReserveImport(ctx context.Context, claim ProgramImportClaimForTest) (ProgramImportLeaseForTest, error)
	ImportGuest(ctx context.Context, target EnclaveLifecycleTarget, entryId Id) (ProgramImportEnclave, error)
	ObserveImport(ctx context.Context, target EnclaveLifecycleTarget, period string) (*ProgramImportObservationForTest, error)
	ImportArchive(ctx context.Context, target EnclaveLifecycleTarget, entryId Id, snapshot ProgramSha256, limit int64) ([]byte, error)
	RestoreImport(ctx context.Context, target EnclaveLifecycleTarget, snapshot ProgramSha256) (ProgramSha256, error)
	EraseImport(ctx context.Context, target EnclaveLifecycleTarget, snapshot ProgramSha256) error
	BindImportPayments(ctx context.Context, binding ProgramImportBindingForTest, payments ProgramImportPaymentsForTest) error
	// Gives the room the settings its guest's Sidecar runs the import under (SetProgramImportGuestForTest).
	BindImportRuntime(ctx context.Context, binding ProgramImportBindingForTest, settings *ProgramSettings) error
	ImportRepository(ctx context.Context, binding ProgramImportBindingForTest, repoId Id) (ProgramImportRepositoryForTest, error)
}

// Answers source with rooms as its import provider. Install the answer in source's place.
func NewProgramImportSourceForTest(t testing.TB, source EnclaveProvisionSource, rooms ProgramImportRoomsForTest) EnclaveProvisionSource {
	t.Helper()
	if !testing.Testing() {
		panic("NewProgramImportSourceForTest runs only in a test binary")
	}
	if source == nil || rooms == nil {
		t.Fatal("an import provider takes a provision source and its rooms")
	}
	return &programImportRoomsSource{EnclaveProvisionSource: source, rooms: rooms}
}

// Makes settings those of an import's dedicated guest: its Sidecar runs under what bound answers, and with nothing
// bound it is a dedicated guest that may do nothing yet. Call it before the Sidecar starts.
func SetProgramImportGuestForTest(t testing.TB, settings *SidecarSettings, bound func() *ProgramSettings) {
	t.Helper()
	if !testing.Testing() {
		panic("SetProgramImportGuestForTest runs only in a test binary")
	}
	if settings == nil || settings.Program == nil || settings.Program.importWrites != nil || bound == nil {
		t.Fatal("an import's guest takes one Sidecar's settings and one binding")
	}
	program := *settings.Program
	program.importWrites = func() *ProgramImportWrites {
		runtime := bound()
		if runtime == nil || runtime.importWrites == nil {
			return nil
		}
		return runtime.importWrites()
	}
	settings.Program = &program
}

// A room's public reads during setup, made as the product's own are, through the exits of the room's Sidecar.
type ProgramImportPublicForTest struct {
	device *Sidecar
	check  *EgressAddressCheck
}

// The public reads of device, a room's enrolled guest.
func NewProgramImportPublicForTest(ctx context.Context, device *Sidecar) (*ProgramImportPublicForTest, error) {
	self := &ProgramImportPublicForTest{device: device}
	err := self.session(ctx, func(ctx context.Context, session *SidecarEgressSession, settings *FetchSettings) error {
		self.check = session.Check()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return self, nil
}

// Runs read over one session of the device's exits.
func (self *ProgramImportPublicForTest) session(ctx context.Context, read func(context.Context, *SidecarEgressSession, *FetchSettings) error) error {
	egress, err := self.device.SidecarEgress()
	if err != nil {
		return err
	}
	settings := egress.Settings()
	ctx, cancel := context.WithTimeout(ctx, settings.FetchTimeout)
	defer cancel()
	session, err := egress.Session(ctx, &SidecarEgressSessionArgs{Egress: AclComputeEgressAuto})
	if err != nil {
		return err
	}
	defer session.Close()
	return read(ctx, session, settings)
}

// One public address's bytes, up to limit, over a session of its own.
func (self *ProgramImportPublicForTest) read(ctx context.Context, target *url.URL, limit int64) (data []byte, err error) {
	err = self.session(ctx, func(ctx context.Context, session *SidecarEgressSession, settings *FetchSettings) error {
		data, err = readProgramImportPublic(ctx, session, target, limit, int64(settings.FetchHeaderMaxByteCount))
		return err
	})
	return data, err
}

// See ProgramImportEnclave.
func (self *ProgramImportPublicForTest) AddressCheck() *EgressAddressCheck { return self.check }

// See ProgramImportResolver.
func (self *ProgramImportPublicForTest) PublicAddresses(ctx context.Context, host string) (addresses []netip.Addr, err error) {
	err = self.session(ctx, func(ctx context.Context, session *SidecarEgressSession, _ *FetchSettings) error {
		addresses, err = session.Resolve(ctx, host)
		return err
	})
	return addresses, err
}

// See ProgramImportReader: a room holds a pin, so it follows no ref.
func (self *ProgramImportPublicForTest) ResolvePublicRef(context.Context, string, string) (string, error) {
	return "", ErrProgramImportChanged
}

// See ProgramImportReader.
func (self *ProgramImportPublicForTest) PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error) {
	target, root, err := programImportArchiveURL(repository, commit)
	if err != nil {
		return nil, "", "", err
	}
	data, err := self.read(ctx, target, limit)
	if err != nil {
		return nil, "", "", err
	}
	return data, root, target.Host, nil
}

// See ProgramImportReader.
func (self *ProgramImportPublicForTest) PublicResource(ctx context.Context, address string, limit int64) ([]byte, error) {
	target, err := importSourceUrl(address)
	if err != nil {
		return nil, err
	}
	return self.read(ctx, target, limit)
}

// See programImportProvisionSource.
type programImportRoomsSource struct {
	EnclaveProvisionSource
	rooms ProgramImportRoomsForTest
}

var _ programImportProvisionSource = (*programImportRoomsSource)(nil)
var _ EnclaveStartAuthority = (*programImportRoomsSource)(nil)

// See EnclaveStartAuthority: the wrapped source's own answer, and a refusal where it gives none.
func (self *programImportRoomsSource) AuthorizeEnclaveStart(ctx context.Context, target EnclaveLifecycleTarget, review EnclaveLaunchReview, mode uint32, key [32]byte) error {
	authority, ok := self.EnclaveProvisionSource.(EnclaveStartAuthority)
	if !ok {
		return ErrSidecarGateDenied
	}
	return authority.AuthorizeEnclaveStart(ctx, target, review, mode, key)
}

// See programImportProvisionSource.
func (self *programImportRoomsSource) importImage() *programImportImage {
	image := self.rooms.ImportImage()
	if image == nil {
		return nil
	}
	answer := &programImportImage{root: image.Root, skills: append([]string{}, image.Skills...), switches: map[programImportRevision][]ProgramImportSwitch{}}
	for _, reviewed := range image.Switches {
		answer.switches[programImportRevision{source: reviewed.Source, digest: reviewed.Digest}] = reviewed.Switches
	}
	return answer
}

// See programImportProvisionSource.
func (self *programImportRoomsSource) importReserve(ctx context.Context, claim programImportClaim) (programImportLease, error) {
	lease, err := self.rooms.ReserveImport(ctx, ProgramImportClaimForTest{
		NetworkId: claim.networkId, MemberId: claim.memberId, DeviceId: claim.deviceId, EnclaveId: claim.enclaveId,
		AgentId: claim.agentId, EffectKey: claim.effectKey, BudgetNanoUsd: claim.budget, Image: claim.image,
		PreviousEntryId: claim.previousEntry,
	})
	if err != nil || lease == nil {
		return nil, err
	}
	return &programImportRoomsLease{lease: lease}, nil
}

// See programImportProvisionSource.
func (self *programImportRoomsSource) importArchive(ctx context.Context, target EnclaveLifecycleTarget, entry Id, snapshot ProgramSha256, limit int64) ([]byte, error) {
	return self.rooms.ImportArchive(ctx, target, entry, snapshot, limit)
}

// See programImportLiveProvider.
func (self *programImportRoomsSource) bindImportPayments(ctx context.Context, binding programImportBinding, payments programImportPayments) error {
	return self.rooms.BindImportPayments(ctx, binding, ProgramImportPaymentsForTest{
		Check: payments.check,
		WakeByPerson: func(ctx context.Context) error {
			return payments.wake(ctx, &programImportWake{person: true})
		},
		WakeByRun: func(tools *EnclaveTools) func(ctx context.Context) error {
			wake := &programImportWake{tools: tools}
			return func(ctx context.Context) error { return payments.wake(ctx, wake) }
		},
	})
}

// See programImportLiveProvider.
func (self *programImportRoomsSource) importObservation(ctx context.Context, target EnclaveLifecycleTarget, period string) (*programImportObservation, error) {
	seen, err := self.rooms.ObserveImport(ctx, target, period)
	if err != nil || seen == nil {
		return nil, err
	}
	return &programImportObservation{
		target: seen.Target, memberId: seen.MemberId, billingAgentId: seen.BillingAgentId, exclusive: true,
		snapshot: seen.Snapshot, seal: seen.Seal, revision: seen.Revision, period: seen.Period, holds: seen.HoldNanoUsds,
		uncertain: seen.Uncertain, restored: seen.Restored, tainted: seen.Tainted, gatewayOnly: seen.GatewayOnly,
		failure: seen.Failure, agent: seen.Agent, commands: seen.Commands, egress: seen.Egress,
	}, nil
}

// See programImportLiveProvider.
func (self *programImportRoomsSource) importGuest(ctx context.Context, target EnclaveLifecycleTarget, entry Id) (ProgramImportEnclave, error) {
	return self.rooms.ImportGuest(ctx, target, entry)
}

// See programImportLiveProvider.
func (self *programImportRoomsSource) importRestore(ctx context.Context, target EnclaveLifecycleTarget, snapshot ProgramSha256) (ProgramSha256, error) {
	return self.rooms.RestoreImport(ctx, target, snapshot)
}

// See programImportLiveProvider.
func (self *programImportRoomsSource) importErase(ctx context.Context, target EnclaveLifecycleTarget, snapshot ProgramSha256) error {
	return self.rooms.EraseImport(ctx, target, snapshot)
}

// See programImportRuntimeProvider.
func (self *programImportRoomsSource) bindImportRuntime(ctx context.Context, binding programImportBinding, settings *ProgramSettings) error {
	return self.rooms.BindImportRuntime(ctx, binding, settings)
}

// See programImportRuntimeProvider.
func (self *programImportRoomsSource) importRepository(ctx context.Context, binding programImportBinding, repoId Id) (programImportRepository, error) {
	repository, err := self.rooms.ImportRepository(ctx, binding, repoId)
	if err != nil || repository == nil {
		return nil, err
	}
	return &programImportRoomsRepository{repository: repository}, nil
}

// See programImportLease.
type programImportRoomsLease struct {
	lease ProgramImportLeaseForTest
}

// See programImportLease.
func (self *programImportRoomsLease) setupGuest(ctx context.Context, target EnclaveLifecycleTarget) (ProgramImportEnclave, error) {
	return self.lease.SetupGuest(ctx, target)
}

// See programImportLease.
func (self *programImportRoomsLease) rollback(ctx context.Context) error {
	return self.lease.Rollback(ctx)
}

// See programImportRepository.
type programImportRoomsRepository struct {
	repository ProgramImportRepositoryForTest
}

// See programImportRepository.
func (self *programImportRoomsRepository) protection(ctx context.Context, ref string) (*programImportProtection, error) {
	return self.repository.Protection(ctx, ref)
}

// See programImportRepository.
func (self *programImportRoomsRepository) branch(ctx context.Context, run ProgramImportExecution, ref string, tip EvsGitOid) (*programImportBranch, Id, []string, error) {
	return self.repository.Branch(ctx, run, ref, tip)
}

// See programImportRepository.
func (self *programImportRoomsRepository) stage(ctx context.Context, oldTip EvsGitOid, proposal programPullProposal, commits [][]byte) error {
	return self.repository.Stage(ctx, oldTip, proposal, commits)
}

// See programImportRepository.
func (self *programImportRoomsRepository) read(ctx context.Context, proposal programPullProposal) (*programPullView, error) {
	return self.repository.Read(ctx, proposal)
}

// See programImportRepository.
func (self *programImportRoomsRepository) push(ctx context.Context, proposal programPullProposal, permit programPullPermit) error {
	return self.repository.Push(ctx, proposal, permit)
}
