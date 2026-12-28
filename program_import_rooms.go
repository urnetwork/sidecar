//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The owner's half of imports in enclaves (§43.7 to §43.9): what an enrolled provision source needs to host them. It
// wraps the source that launches the person's enclaves and adds an import's reservation, its setup, its snapshot, its
// restore at each later start and what its page reads, each over the stream program_import_room_wire.go describes.
//
// This device alone decides and records: the enclave's daemon carries out one step at a time and is believed about its
// own container only. The record of each import is a sealed file of this device's, by the import's enclave: the billing
// agent and effect key it was reserved under, what its agent starts from, and its snapshot and seal. It says nothing
// that the signed program record does not check again.
package sidecar

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// The enrolled release's inventory for imports: its room image and what the release reviewed of single packs.
type ProgramImportRoomsImage struct {
	// The measured payload root of the image an import's enclave starts from.
	Root ProgramSha256
	// The names of the skills the image holds itself, which no pack may take. Empty is none; nil is unknown, and then
	// no import is offered.
	Skills   []string
	Switches []ProgramImportRoomsSwitches
}

// The switches the release knows of one source at one tree.
type ProgramImportRoomsSwitches struct {
	Source   string
	Digest   ProgramSha256
	Switches []ProgramImportSwitch
}

// What the rooms are made of.
type ProgramImportRoomsArgs struct {
	Settings *ProgramImportRoomsSettings
	Device   *Sidecar
	// Launches the enclaves. Its RoomPeer is how each room is reached.
	Source EnclaveProvisionSource
	// Answers the current image, nil while it has none that hosts imports.
	Image func() *ProgramImportRoomsImage

	// A test's stream to a room, vault, running state and stop; nil for the device's own.
	open  func(ctx context.Context, target EnclaveLifecycleTarget) (net.Conn, error)
	vault programImportVault
	store SidecarStore
	card  func(ctx context.Context, enclaveId Id) (*EnclaveKeeperCard, error)
	stop  func(ctx context.Context, enclaveId Id) error
	check func(ctx context.Context) (*EgressAddressCheck, error)
	clock Clock
}

// An EnclaveProvisionSource that hosts imports too. Give it to InstallEnclaveProvisioner in the wrapped source's place.
// Safe for concurrent use.
type ProgramImportRooms struct {
	EnclaveProvisionSource
	args     ProgramImportRoomsArgs
	settings ProgramImportRoomsSettings

	stateLock sync.Mutex
	// By enclave: what its owner bound, and its runtime link.
	payments map[Id]*programImportRoomsPayments
	links    map[Id]*programImportRoomsLink
}

// What an import's owner bound: the binding, and its payment hooks.
type programImportRoomsPayments struct {
	binding  programImportBinding
	payments programImportPayments
}

// The runtime link to one incarnation, and how to end it and see it ended.
type programImportRoomsLink struct {
	incarnation uint64
	cancel      context.CancelFunc
	done        chan struct{}
}

var _ programImportProvisionSource = (*ProgramImportRooms)(nil)

// Wraps args.Source.
func NewProgramImportRooms(args *ProgramImportRoomsArgs) (*ProgramImportRooms, error) {
	if args == nil || args.Settings == nil || args.Device == nil || args.Source == nil || args.Image == nil {
		return nil, ErrProgramImportUnavailable
	}
	self := &ProgramImportRooms{
		EnclaveProvisionSource: args.Source, args: *args, settings: *args.Settings,
		payments: map[Id]*programImportRoomsPayments{}, links: map[Id]*programImportRoomsLink{},
	}
	if self.args.open == nil {
		self.args.open = self.openRoom
	}
	if self.args.vault == nil {
		self.args.vault = &programImportMemberVault{client: args.Device.EvsClient}
	}
	if self.args.card == nil {
		self.args.card = self.keeperCard
	}
	if self.args.stop == nil {
		self.args.stop = self.stopRoom
	}
	if self.args.check == nil {
		self.args.check = self.addressCheck
	}
	if self.args.clock == nil {
		self.args.clock = args.Device.clock
	}
	return self, nil
}

// See enclaveProvisionSourceAs: whatever else the launching source can do, it still does.
func (self *ProgramImportRooms) wrappedProvisionSource() EnclaveProvisionSource {
	return self.EnclaveProvisionSource
}

// Opens a stream to the import's daemon, for this person's device and enclave alone. The source answers the client the
// incarnation enrolled as, which is not its Sidecar's id: the client's Hello says whose it is.
func (self *ProgramImportRooms) openRoom(ctx context.Context, target EnclaveLifecycleTarget) (net.Conn, error) {
	dispatcher, clientId, err := self.RoomPeer(ctx, target)
	if err != nil {
		return nil, err
	}
	identity := self.args.Device.Identity()
	state, stateErr := self.args.Device.verifiedConfigState()
	if dispatcher == nil || identity == nil || stateErr != nil || !modelEnclavePair(state, identity.SidecarId, target.SidecarId, self.args.clock.Now()) {
		return nil, ErrProgramImportUnavailable
	}
	peer, err := (&subprotocolSocketOpener{subprotocol: dispatcher}).verify(ctx, clientId)
	if err != nil {
		return nil, err
	}
	if peer == nil || peer.Restricted || peer.Admission == nil || peer.SidecarId != target.SidecarId {
		return nil, ErrProgramImportUnavailable
	}
	stream, err := dispatcher.OpenStream(ctx, clientId, &StreamOpenRequest{Target: programImportRoomTarget, EndsWithSession: true})
	if err != nil {
		return nil, err
	}
	return stream, nil
}

// The card the enclave's keeper keeps of it.
func (self *ProgramImportRooms) keeperCard(ctx context.Context, enclaveId Id) (*EnclaveKeeperCard, error) {
	lifecycle, err := self.args.Device.EnclaveLifecycle()
	if err != nil || lifecycle == nil || lifecycle.Keeper == nil {
		return nil, ErrProgramImportUnavailable
	}
	return lifecycle.Keeper.Card(ctx, enclaveId)
}

// Stops the machine of an import that was never installed or was replaced. Its settings stay listed as stopped, since a
// removal is the person's own signed act (§43.7).
func (self *ProgramImportRooms) stopRoom(ctx context.Context, enclaveId Id) error {
	lifecycle, err := self.args.Device.EnclaveLifecycle()
	if err != nil {
		return ErrProgramImportUnavailable
	}
	return stopImportRoom(ctx, lifecycle, enclaveId)
}

// Asks which addresses the device's exits show.
func (self *ProgramImportRooms) addressCheck(ctx context.Context) (*EgressAddressCheck, error) {
	return NewProgramImportExits(self.args.Device).AddressCheck(ctx)
}

// One call to a room.
func (self *ProgramImportRooms) call(ctx context.Context, target EnclaveLifecycleTarget, op string, args any, body io.Reader, reply io.Writer, limit int64, result any) error {
	conn, err := self.args.open(ctx, target)
	if err != nil {
		return errors.Join(ErrProgramImportUnavailable, err)
	}
	return newProgramImportRoomLink(conn, self.settings.Wire).call(ctx, target, op, args, body, reply, limit, result)
}

// Waits until the room of a started enclave answers.
func (self *ProgramImportRooms) reach(ctx context.Context, target EnclaveLifecycleTarget) (*programImportRoomObservation, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.ReachTimeout)
	defer cancel()
	for {
		observed := &programImportRoomObservation{}
		err := self.call(ctx, target, programImportOpObserve, struct{}{}, nil, nil, 0, observed)
		var refusal *programImportRoomRefusal
		if err == nil || errors.As(err, &refusal) {
			return observed, err
		}
		select {
		case <-self.args.clock.After(self.settings.RetryInterval):
		case <-ctx.Done():
			return nil, errors.Join(ErrProgramImportUnavailable, err)
		}
	}
}

// The local folder of the records, one file by enclave.
const programImportRoomsDirectory = "program-import-rooms"

// Ends the name of a snapshot's local file on its way to the vault, after its enclave's id.
const programImportHeldSnapshot = ".snapshot"

// What this device keeps of one import's enclave.
type programImportRoomRecord struct {
	NetworkId      Id     `json:"network_id"`
	MemberId       Id     `json:"member_id"`
	DeviceId       Id     `json:"device_id"`
	VaultId        Id     `json:"vault_id"`
	EnclaveId      Id     `json:"enclave_id"`
	BillingAgentId Id     `json:"billing_agent_id"`
	EffectKey      string `json:"effect_key"`
	Name           string `json:"name"`
	// Empty while it is set up, then "ready", "failed" or "erased". It is "rollback" from when a setup's end was decided
	// until its enclave has been stopped and its vault cleared, so a device that goes away between them ends it later.
	Phase    string                  `json:"phase,omitempty"`
	Start    *programImportRoomStart `json:"start,omitempty"`
	Snapshot string                  `json:"snapshot,omitempty"`
	Seal     string                  `json:"seal,omitempty"`
	Revision Id                      `json:"revision"`
}

// Where this device keeps a record of each import's enclave.
func (self *ProgramImportRooms) records() (SidecarStore, error) {
	local := self.args.store
	if local == nil {
		local = self.args.Device.LocalStore()
	}
	if local == nil {
		return nil, ErrProgramImportUnavailable
	}
	return local.Directory(programImportRoomsDirectory, programImportRoomsDirectory)
}

// The record of an import's enclave, which must be this person's, on this device.
func (self *ProgramImportRooms) record(enclaveId Id) (*programImportRoomRecord, error) {
	store, err := self.records()
	if err != nil {
		return nil, err
	}
	file, err := store.Open(enclaveId.String())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrProgramImportChanged
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	limit := self.settings.RecordMaxByteCount
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || limit < int64(len(raw)) {
		return nil, ErrSidecarStoreFailed
	}
	record := &programImportRoomRecord{}
	if programImportRoomDecode(raw, record) != nil || record.EnclaveId != enclaveId {
		return nil, ErrSidecarStoreFailed
	}
	identity := self.args.Device.Identity()
	if identity == nil || identity.NetworkId != record.NetworkId || identity.SidecarId != record.DeviceId {
		return nil, ErrProgramImportChanged
	}
	return record, nil
}

// Writes a record under a new revision.
func (self *ProgramImportRooms) save(record *programImportRoomRecord) error {
	store, err := self.records()
	if err != nil {
		return err
	}
	record.Revision = NewId()
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	file, err := store.Create(record.EnclaveId.String())
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(raw); err != nil {
		return err
	}
	return file.Commit()
}

// See programImportProvisionSource.
func (self *ProgramImportRooms) importImage() *programImportImage {
	image := self.args.Image()
	if image == nil || image.Root == (ProgramSha256{}) || image.Skills == nil {
		return nil
	}
	answer := &programImportImage{root: image.Root, skills: slices.Clone(image.Skills), switches: map[programImportRevision][]ProgramImportSwitch{}}
	for _, reviewed := range image.Switches {
		answer.switches[programImportRevision{source: reviewed.Source, digest: reviewed.Digest}] = slices.Clone(reviewed.Switches)
	}
	return answer
}

// See programImportProvisionSource.
func (self *ProgramImportRooms) importReserve(ctx context.Context, claim programImportClaim) (programImportLease, error) {
	image := self.importImage()
	identity := self.args.Device.Identity()
	if image == nil || image.root != claim.image || identity == nil || identity.NetworkId != claim.networkId || identity.SidecarId != claim.deviceId ||
		claim.enclaveId == (Id{}) || claim.agentId == (Id{}) || claim.memberId == (Id{}) || claim.vaultId == (Id{}) || !isDnsLowerLdhLabel(claim.name) {
		return nil, ErrProgramImportChanged
	}
	if _, err := self.record(claim.enclaveId); err == nil {
		// one reservation for each enclave, never taken up again
		return nil, ErrProgramImportChanged
	} else if !errors.Is(err, ErrProgramImportChanged) {
		return nil, err
	}
	record := &programImportRoomRecord{
		NetworkId: claim.networkId, MemberId: claim.memberId, DeviceId: claim.deviceId, VaultId: claim.vaultId, EnclaveId: claim.enclaveId,
		BillingAgentId: claim.agentId, EffectKey: claim.effectKey.String(), Name: claim.name,
	}
	if err := self.save(record); err != nil {
		return nil, err
	}
	return &programImportRoomLease{rooms: self, record: record}, ctx.Err()
}

// One import's setup.
type programImportRoomLease struct {
	rooms  *ProgramImportRooms
	record *programImportRoomRecord
}

// See programImportLease.
func (self *programImportRoomLease) setupGuest(ctx context.Context, target EnclaveLifecycleTarget) (ProgramImportEnclave, error) {
	if target.EnclaveId != self.record.EnclaveId || self.record.Phase != "" {
		return nil, ErrProgramImportChanged
	}
	observed, err := self.rooms.reach(ctx, target)
	if err != nil {
		return nil, err
	}
	if observed.Phase != programImportRoomNew {
		return nil, ErrProgramImportChanged
	}
	return self.rooms.client(ctx, target, self.record)
}

// See programImportLease. The enclave stops and keeps nothing: its disk goes with it, and what of it reached the vault
// is erased. What is not done here, the device's next look does (recoverImports).
func (self *programImportRoomLease) rollback(ctx context.Context) error {
	if self.record.Phase == "erased" {
		return nil
	}
	return self.rooms.abandon(ctx, self.record)
}

// Undoes an import that was not signed: its enclave stops, and what the vault holds of it goes. A repeat goes on.
func (self *ProgramImportRooms) abandon(ctx context.Context, record *programImportRoomRecord) error {
	if record.Phase != "rollback" {
		record.Phase = "rollback"
		if err := self.save(record); err != nil {
			return err
		}
	}
	if err := self.args.stop(ctx, record.EnclaveId); err != nil {
		return err
	}
	if err := self.eraseVault(ctx, record); err != nil {
		return err
	}
	record.Phase = "failed"
	return self.save(record)
}

// Removes the import's snapshot and pack from the member's vault.
func (self *ProgramImportRooms) eraseVault(ctx context.Context, record *programImportRoomRecord) error {
	if record.Snapshot == "" {
		// nothing of it was written
		return nil
	}
	return self.args.vault.erase(ctx, record.VaultId, programImportSnapshotPath(record.EnclaveId), programImportPackPath(record.EnclaveId))
}

// A room's enclave as setup and the live checks use it.
type programImportRoomClient struct {
	rooms  *ProgramImportRooms
	target EnclaveLifecycleTarget
	record *programImportRoomRecord
	check  *EgressAddressCheck
	// The approved pack, from its setup to its snapshot.
	pack       map[string][]byte
	executable []string
	start      *programImportRoomStart
}

var _ ProgramImportEnclave = (*programImportRoomClient)(nil)
var _ ProgramFeaturedInstaller = (*programImportRoomClient)(nil)

// The enclave's room as setup uses it, with the device's exit addresses checked now.
func (self *ProgramImportRooms) client(ctx context.Context, target EnclaveLifecycleTarget, record *programImportRoomRecord) (*programImportRoomClient, error) {
	check, err := self.args.check(ctx)
	if err != nil {
		return nil, err
	}
	return &programImportRoomClient{rooms: self, target: target, record: record, check: check}, nil
}

// See ProgramImportEnclave.
func (self *programImportRoomClient) AddressCheck() *EgressAddressCheck { return self.check }

// See ProgramImportReader. A room holds a pin and follows no ref.
func (self *programImportRoomClient) ResolvePublicRef(context.Context, string, string) (string, error) {
	return "", ErrProgramImportChanged
}

// See ProgramImportResolver.
func (self *programImportRoomClient) PublicAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	result := &programImportReadResult{}
	err := self.rooms.call(ctx, self.target, programImportOpAddresses, &programImportReadArgs{Host: host}, nil, nil, 0, result)
	return result.Addresses, err
}

// See ProgramImportReader.
func (self *programImportRoomClient) PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error) {
	data, result := &bytes.Buffer{}, &programImportReadResult{}
	err := self.rooms.call(ctx, self.target, programImportOpArchive, &programImportReadArgs{Repository: repository, Commit: commit, Limit: limit}, nil, data, limit, result)
	return data.Bytes(), result.Root, result.Host, err
}

// See ProgramImportReader.
func (self *programImportRoomClient) PublicResource(ctx context.Context, address string, limit int64) ([]byte, error) {
	data := &bytes.Buffer{}
	err := self.rooms.call(ctx, self.target, programImportOpResource, &programImportReadArgs{Address: address, Limit: limit}, nil, data, limit, &programImportReadResult{})
	return data.Bytes(), err
}

// See ProgramImportEnclave.
func (self *programImportRoomClient) Setup(ctx context.Context, request *ProgramImportSetup) error {
	_, err := self.setup(ctx, request, nil)
	return err
}

// See ProgramFeaturedInstaller.
func (self *programImportRoomClient) SetupFeatured(ctx context.Context, request *ProgramImportSetup, tools []ProgramFeaturedTool) ([]ProgramSha256, error) {
	if request.Script != "" {
		return nil, ErrProgramImportTree
	}
	return self.setup(ctx, request, tools)
}

// Runs the setup in the room, once, and answers the tools it installed. Its log is kept whether it finished or not.
func (self *programImportRoomClient) setup(ctx context.Context, request *ProgramImportSetup, tools []ProgramFeaturedTool) ([]ProgramSha256, error) {
	if self.record.Phase != "" || self.pack != nil {
		return nil, ErrProgramImportChanged
	}
	self.pack, self.executable = request.Pack, request.Executable
	reader, writer := io.Pipe()
	go func() { writer.CloseWithError(programImportPackArchive(request.Pack, request.Executable, writer)) }()
	defer reader.Close()
	result := &programImportSetupResult{}
	err := self.rooms.call(ctx, self.target, programImportOpSetup, &programImportSetupArgs{
		Package: request.harness, Script: request.Script, Hosts: request.Network.allowed, Environment: request.Environment, Tools: tools,
	}, reader, nil, 0, result)
	// the setup's own log, whether it finished or not
	var refusal *programImportRoomRefusal
	if errors.As(err, &refusal) {
		result.Usage = refusal.usage
	}
	request.Network.merge(result.Usage)
	return result.Installed, err
}

// See ProgramImportEnclave.
func (self *programImportRoomClient) Install(ctx context.Context, request *ProgramImportInstall) error {
	if self.pack == nil || self.start != nil || len(request.Command) < 4 || !slices.Equal(request.Command, importInstallCommand(request.Command[2])) {
		return ErrProgramImportChanged
	}
	if request.Egress == "hosts" {
		// no enclave narrows its egress to named hosts yet, and none may have more than the person chose
		return ErrProgramImportUnavailable
	}
	start := &programImportRoomStart{
		Name: self.record.Name, Harness: request.Command[2], Model: request.Model, Workspace: request.Workspace, Environment: request.Environment,
	}
	// the values' own setup time bounds it, which ctx has
	err := self.rooms.call(ctx, self.target, programImportOpInstall, &programImportInstallArgs{
		Start: start, Items: request.Items, Off: request.Off, Trust: request.Trust, Egress: request.Egress,
	}, nil, nil, 0, &struct{}{})
	if err != nil {
		return err
	}
	self.start = start
	return nil
}

// See ProgramImportEnclave.
func (self *programImportRoomClient) Configuration(ctx context.Context) (map[string][]byte, error) {
	archive := &bytes.Buffer{}
	limit := self.rooms.settings.ConfigurationMaxByteCount
	if err := self.rooms.call(ctx, self.target, programImportOpConfiguration, struct{}{}, nil, archive, limit, &struct{}{}); err != nil {
		return nil, err
	}
	return readProgramImportPackArchive(archive)
}

// See ProgramImportEnclave. The archive passes over this device's own sealed disk, since a write names its size first.
func (self *programImportRoomClient) Snapshot(ctx context.Context, name string, seal ProgramSha256) (ProgramSha256, error) {
	record := self.record
	if self.start == nil || record.Phase != "" || name != programImportSnapshotPath(record.EnclaveId) {
		return ProgramSha256{}, ErrProgramImportChanged
	}
	store, err := self.rooms.records()
	if err != nil {
		return ProgramSha256{}, err
	}
	held := record.EnclaveId.String() + programImportHeldSnapshot
	defer store.Remove(held)
	result := &programImportSnapshotResult{}
	digest, err := self.hold(ctx, store, held, seal, result)
	if err != nil {
		return ProgramSha256{}, err
	}
	// Recorded before the write, so a rollback knows what to erase.
	record.Snapshot = digest.String()
	if err := self.rooms.save(record); err != nil {
		return ProgramSha256{}, err
	}
	pack := &bytes.Buffer{}
	compressed := gzip.NewWriter(pack)
	if err := errors.Join(programImportPackArchive(self.pack, self.executable, compressed), compressed.Close()); err != nil {
		return ProgramSha256{}, err
	}
	if err := self.rooms.args.vault.write(ctx, record.VaultId, programImportPackPath(record.EnclaveId), pack, int64(pack.Len())); err != nil {
		return ProgramSha256{}, err
	}
	file, err := store.Open(held)
	if err != nil {
		return ProgramSha256{}, err
	}
	defer file.Close()
	if err := self.rooms.args.vault.write(ctx, record.VaultId, name, file, result.ByteCount); err != nil {
		return ProgramSha256{}, err
	}
	record.Phase, record.Seal, record.Start = "ready", seal.String(), self.start
	if err := self.rooms.save(record); err != nil {
		return ProgramSha256{}, err
	}
	return digest, ctx.Err()
}

// Brings the packed files to this device's sealed disk and checks them against what the enclave says it sent.
func (self *programImportRoomClient) hold(ctx context.Context, store SidecarStore, name string, seal ProgramSha256, result *programImportSnapshotResult) (ProgramSha256, error) {
	file, err := store.Create(name)
	if err != nil {
		return ProgramSha256{}, err
	}
	defer file.Close()
	limit := self.rooms.settings.Layer.PackedMaxByteCount
	digest := newProgramImportDigest(file, limit)
	if err := self.rooms.call(ctx, self.target, programImportOpSnapshot, &programImportSnapshotArgs{Seal: seal}, nil, digest, limit, result); err != nil {
		return ProgramSha256{}, err
	}
	if digest.sum() != result.Snapshot || digest.count != result.ByteCount || digest.count == 0 {
		return ProgramSha256{}, ErrProgramImportSnapshot
	}
	return result.Snapshot, file.Commit()
}

// The installed record of target's import.
func (self *ProgramImportRooms) installed(target EnclaveLifecycleTarget) (*programImportRoomRecord, error) {
	record, err := self.record(target.EnclaveId)
	if err != nil {
		return nil, err
	}
	if record.Phase != "ready" || !record.Start.valid() {
		return nil, ErrProgramImportChanged
	}
	return record, nil
}

// See programImportLiveProvider. A stopped import is read from this device's record alone; a running one must say so
// itself, and of one that does not answer only its silence is known.
func (self *ProgramImportRooms) importObservation(ctx context.Context, target EnclaveLifecycleTarget, period string) (*programImportObservation, error) {
	record, err := self.installed(target)
	if err != nil {
		return nil, err
	}
	snapshot, ok := agentxSha256(record.Snapshot)
	seal, sealOk := agentxSha256(record.Seal)
	if !ok || !sealOk {
		return nil, ErrProgramImportChanged
	}
	observation := &programImportObservation{
		target: target, memberId: record.MemberId, billingAgentId: record.BillingAgentId, exclusive: true, snapshot: snapshot, seal: seal,
		period: period, holds: map[Id]uint64{}, revision: programImportStoppedRevision(record, target),
	}
	card, err := self.args.card(ctx, target.EnclaveId)
	if err != nil {
		return nil, err
	}
	if card == nil || card.Target != target {
		return nil, ErrProgramImportChanged
	}
	if !card.Running {
		return observation, nil
	}
	if card.Unreachable {
		// the broker has not heard from it for minutes, so nobody waits for it here
		observation.silent = true
		return observation, nil
	}
	observed := &programImportRoomObservation{}
	if err := self.call(ctx, target, programImportOpObserve, struct{}{}, nil, nil, 0, observed); err != nil {
		if self.paymentsAt(target) {
			if ctx.Err() != nil || errors.As(err, new(*programImportRoomRefusal)) {
				return nil, err
			}
			observation.silent = true
			return observation, nil
		}
		// started, and its daemon not up yet
		observation.waking = true
		return observation, nil
	}
	observation.revision, observation.egress, observation.commands, observation.agent = observed.Revision, observed.Egress, observed.Commands, observed.Agent
	observation.fresh = observed.Phase == programImportRoomNew
	observation.waking = observation.fresh || observed.Phase == programImportRoomInstalled
	observation.bound = observed.Bound && self.linked(target.EnclaveId, target.Incarnation)
	observation.unlinked = observed.Phase == programImportRoomReady && !observed.Bound
	if observed.Phase == programImportRoomFailed {
		observation.failure = "run"
		if !observed.Restored {
			// its device went away while it restored, or was refused and could not stop it: no harness ran in it
			observation.failure = "cut"
		}
	}
	if observed.IdleMillis != nil {
		idle := time.Duration(*observed.IdleMillis) * time.Millisecond
		observation.idle = &idle
	}
	// Every call through an import's container is a tainted run's, and `ur install --gateway` gives its harness no
	// other way to a model, so both hold of a room whose files are its seal's.
	observation.restored = observed.Restored && observed.Phase == programImportRoomReady && observed.Snapshot == snapshot && observed.Seal == seal
	observation.tainted, observation.gatewayOnly = observation.restored, observation.restored
	if observed.Holds == nil {
		observation.holds = nil
	}
	for text, amount := range observed.Holds {
		id, err := ParseId(text)
		if err != nil {
			return nil, ErrProgramImportChanged
		}
		observation.holds[id] = amount
	}
	return observation, nil
}

// The revision of an import whose enclave is stopped: the same until its record or its incarnation changes.
func programImportStoppedRevision(record *programImportRoomRecord, target EnclaveLifecycleTarget) Id {
	digest := sha256.New()
	digest.Write(record.Revision[:])
	digest.Write(target.EnclaveId[:])
	binary.Write(digest, binary.BigEndian, target.Incarnation)
	revision := Id{}
	copy(revision[:], digest.Sum(nil))
	return revision
}

// See programImportLiveProvider: the live room, whose files the seal is checked against. Nothing can be set up in it.
func (self *ProgramImportRooms) importGuest(ctx context.Context, target EnclaveLifecycleTarget, entry Id) (ProgramImportEnclave, error) {
	record, err := self.installed(target)
	if err != nil {
		return nil, err
	}
	return self.client(ctx, target, record)
}

// See programImportLiveProvider. The message that woke the import waits for this (Appendix K's K-123), at most as long as
// the room may take to answer and a step may last. A run whose send woke it can be at its limit meanwhile: the enclave
// already runs on the person's word, so the restore still finishes.
func (self *ProgramImportRooms) importRestore(ctx context.Context, target EnclaveLifecycleTarget, snapshot ProgramSha256) (ProgramSha256, error) {
	record, err := self.installed(target)
	if err != nil {
		return ProgramSha256{}, err
	}
	seal, ok := agentxSha256(record.Seal)
	if !ok || record.Snapshot != snapshot.String() {
		return ProgramSha256{}, ErrProgramImportChanged
	}
	clock := clockOrReal(self.args.clock)
	wait := &HarnessWait{Row: "K-123", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the import's enclave to start with its files",
		Deadline: clock.Now().Add(self.settings.ReachTimeout + self.settings.StepTimeout)}
	return waitForWork(context.WithValue(ctx, harnessPastRunLimitKey{}, true), clock, wait, func(ctx context.Context) (ProgramSha256, error) {
		return self.restore(ctx, target, record, snapshot, seal)
	})
}

// Has the room of target unpack and check the snapshot of record.
func (self *ProgramImportRooms) restore(ctx context.Context, target EnclaveLifecycleTarget, record *programImportRoomRecord, snapshot ProgramSha256,
	seal ProgramSha256) (ProgramSha256, error) {
	if _, err := self.reach(ctx, target); err != nil {
		return ProgramSha256{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.StepTimeout)
	defer cancel()
	result := &programImportSnapshotResult{}
	err := self.call(ctx, target, programImportOpRestore, &programImportRestoreArgs{
		VaultId: record.VaultId, Path: programImportSnapshotPath(record.EnclaveId), Snapshot: snapshot, Seal: seal, Start: record.Start,
	}, nil, nil, 0, result)
	return result.Snapshot, err
}

// See programImportLiveProvider. The record stays, erased, so the enclave is never taken for a new one.
func (self *ProgramImportRooms) importErase(ctx context.Context, target EnclaveLifecycleTarget, snapshot ProgramSha256) error {
	record, err := self.record(target.EnclaveId)
	if err != nil {
		return err
	}
	if record.Snapshot != snapshot.String() {
		return ErrProgramImportChanged
	}
	self.unbind(target.EnclaveId)
	if err := self.eraseVault(ctx, record); err != nil {
		return err
	}
	record.Phase, record.Start = "erased", nil
	return self.save(record)
}

// See programImportProvisionSource: the approved pack, from the vault, which the caller digests again.
func (self *ProgramImportRooms) importArchive(ctx context.Context, target EnclaveLifecycleTarget, entry Id, snapshot ProgramSha256, limit int64) ([]byte, error) {
	record, err := self.installed(target)
	if err != nil {
		return nil, err
	}
	if record.Snapshot != snapshot.String() || limit <= 0 {
		return nil, ErrProgramImportChanged
	}
	archive := &bytes.Buffer{}
	err = self.args.vault.read(ctx, record.VaultId, programImportPackPath(record.EnclaveId), limit, newProgramImportDigest(archive, limit))
	return archive.Bytes(), err
}

// See programImportLiveProvider.
func (self *ProgramImportRooms) bindImportPayments(ctx context.Context, binding programImportBinding, payments programImportPayments) error {
	if binding.EnclaveId == (Id{}) || payments.check == nil || payments.wake == nil {
		return ErrProgramImportChanged
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.payments[binding.EnclaveId] = &programImportRoomsPayments{binding: binding, payments: payments}
	return ctx.Err()
}

// Whether this process bound the hooks of exactly this incarnation, so its room has answered before.
func (self *ProgramImportRooms) paymentsAt(target EnclaveLifecycleTarget) bool {
	bound := self.paymentsOf(target.EnclaveId)
	return bound != nil && bound.binding.Incarnation == target.Incarnation
}

// The hooks bound for an import's enclave, nil for none.
func (self *ProgramImportRooms) paymentsOf(enclaveId Id) *programImportRoomsPayments {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.payments[enclaveId]
}

// See programImportRuntimeProvider. One link for each incarnation: a second call while it stands changes nothing.
func (self *ProgramImportRooms) bindImportRuntime(ctx context.Context, binding programImportBinding, settings *ProgramSettings) error {
	record, err := self.record(binding.EnclaveId)
	if err != nil {
		return err
	}
	bound := self.paymentsOf(binding.EnclaveId)
	scope := settings.importWrites()
	if bound == nil || bound.binding.Incarnation != binding.Incarnation || scope == nil || scope.host == nil || scope.enclaveId != binding.EnclaveId {
		return ErrProgramImportChanged
	}
	if self.linked(binding.EnclaveId, binding.Incarnation) {
		return ctx.Err()
	}
	card, err := self.args.card(ctx, binding.EnclaveId)
	if err != nil {
		return err
	}
	if card == nil || card.Target.EnclaveId != binding.EnclaveId || card.Target.Incarnation != binding.Incarnation {
		return ErrProgramImportChanged
	}
	target := card.Target
	conn, err := self.args.open(ctx, target)
	if err != nil {
		return errors.Join(ErrProgramImportUnavailable, err)
	}
	link := newProgramImportRoomLink(conn, self.settings.Wire)
	raw, err := json.Marshal(&programImportRuntimeArgs{Name: record.Name, EntryId: scope.entryId, ProgramId: scope.programId, NetworkId: scope.networkId,
		BillingAgentId: record.BillingAgentId})
	if err == nil {
		err = link.sendJson(programImportFrameCall, &programImportRoomCall{Op: programImportOpRuntime, EnclaveId: target.EnclaveId, Incarnation: target.Incarnation, Args: raw})
	}
	if err == nil {
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		var kind byte
		var payload []byte
		if kind, payload, err = link.receive(); err == nil && kind == programImportFrameFailure {
			err = link.failure(payload)
		} else if err == nil && kind != programImportFrameAnswer {
			err = ErrProgramImportUnavailable
		}
		stop()
	}
	if err = errors.Join(err, ctx.Err()); err != nil {
		conn.Close()
		return err
	}
	self.serveLink(binding, link, &programImportRuntimeServer{link: link, host: scope.host, check: bound.payments.check, cancels: map[uint64]context.CancelFunc{}})
	return nil
}

// The device's own life, which every link ends with.
func (self *ProgramImportRooms) lifetime() context.Context {
	if ctx := self.args.Device.ctx; ctx != nil {
		return ctx
	}
	return context.Background()
}

// Whether the runtime link of an incarnation stands.
func (self *ProgramImportRooms) linked(enclaveId Id, incarnation uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	link := self.links[enclaveId]
	return link != nil && link.incarnation == incarnation
}

// Answers a link's questions until it ends, in the place of the enclave's last.
func (self *ProgramImportRooms) serveLink(binding programImportBinding, link *programImportRoomLink, server *programImportRuntimeServer) {
	ctx, cancel := context.WithCancel(self.lifetime())
	held := &programImportRoomsLink{incarnation: binding.Incarnation, cancel: cancel, done: make(chan struct{})}
	previous := func() *programImportRoomsLink {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		previous := self.links[binding.EnclaveId]
		self.links[binding.EnclaveId] = held
		return previous
	}()
	if previous != nil {
		previous.cancel()
	}
	go func() {
		defer close(held.done)
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.links[binding.EnclaveId] == held {
				delete(self.links, binding.EnclaveId)
			}
		}()
		defer cancel()
		defer link.conn.Close()
		server.serve(ctx)
	}()
}

// Ends an import's link and forgets its hooks.
func (self *ProgramImportRooms) unbind(enclaveId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.payments, enclaveId)
	if link := self.links[enclaveId]; link != nil {
		link.cancel()
	}
}

// Reads a tar programImportPackArchive wrote.
func readProgramImportPackArchive(in io.Reader) (map[string][]byte, error) {
	files := map[string][]byte{}
	err := walkProgramImportPackArchive(in, func(name string, data []byte, _ bool) error {
		if _, twice := files[name]; twice || strings.HasPrefix(name, "/") {
			return ErrProgramImportTree
		}
		files[name] = data
		return nil
	})
	return files, err
}
