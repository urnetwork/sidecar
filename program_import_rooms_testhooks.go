//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The seam through which a test world's rooms stand in for the enrolled import provider (§43.9): what reserves an
// import's subject, opens its new room for setup and answers for it while it runs. A deployment supplies that provider
// and none does yet, so everything before and after it is the product's own. No release build has this file.

package sidecar

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

// The private values the provider and the owner pass each other, by name for a world outside this package.
type ProgramImportBindingForTest = programImportBinding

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

// The person's device answers for an import's repository, so no room does. The name stands for the test rooms that still
// refuse one.
type ProgramImportRepositoryForTest interface{}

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

// A room's public reads during setup: the product's own, through the exits of the room's Sidecar.
type ProgramImportPublicForTest struct {
	*ProgramImportExits
	check *EgressAddressCheck
}

// The agent whose budget an import's own enclave charges its model calls to, zero before the import is bound to it.
func ProgramImportBillingForTest(t testing.TB, enclave *Sidecar) Id {
	t.Helper()
	infer, err := sidecarComputeComponent[sidecarInfer](enclave, computeInferComponentName)
	if err != nil {
		t.Fatalf("the enclave's own models: %v", err)
	}
	if agentId := infer.router.importBillingAgentId.Load(); agentId != nil {
		return *agentId
	}
	return Id{}
}

// The public reads of device, a room's enrolled guest.
func NewProgramImportPublicForTest(ctx context.Context, device *Sidecar) (*ProgramImportPublicForTest, error) {
	exits := NewProgramImportExits(device)
	check, err := exits.AddressCheck(ctx)
	if err != nil {
		return nil, err
	}
	return &ProgramImportPublicForTest{ProgramImportExits: exits, check: check}, nil
}

// See ProgramImportEnclave.
func (self *ProgramImportPublicForTest) AddressCheck() *EgressAddressCheck { return self.check }

// See ProgramImportReader: a room holds a pin, so it follows no ref.
func (self *ProgramImportPublicForTest) ResolvePublicRef(context.Context, string, string) (string, error) {
	return "", ErrProgramImportChanged
}

// Dials host at one of addrs on port 443 through an exit, as the enclave's own egress leaves (§43.8). The caller closes
// the connection.
func (self *ProgramImportPublicForTest) Tunnel(ctx context.Context, host string, addrs []netip.Addr) (net.Conn, error) {
	return self.DialPublic(ctx, host, addrs)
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
