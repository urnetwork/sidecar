//go:build !ios_extension && !sidecar_http && !js

// An import from its reservation to its removal (§43.7 to §43.12) between the two real ends, the owner's rooms and the
// enclave's, over a pipe in memory: what each phase leaves, what a wake restores, what a stranger or a changed file is
// refused, and what stands of it once its owner is away. Its container is a folder and its programs are the test's.
package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A process of a test's container that already ended.
type importRoomTestProcess struct {
	code int
}

// A fixed pid.
func (self *importRoomTestProcess) Pid() int { return 1 }

// The exit code: it ended already.
func (self *importRoomTestProcess) Wait() (int, error) { return self.code, nil }

// Nothing is left to signal.
func (self *importRoomTestProcess) Signal(os.Signal) error { return nil }

// Nothing is left to end.
func (self *importRoomTestProcess) Terminate() error { return nil }

// Nothing is left to end.
func (self *importRoomTestProcess) Kill() error { return nil }

// The enclave's clock, which stands until a test moves it.
type importRoomTestClock struct {
	RealClock
	stateLock sync.Mutex
	now       time.Time
}

// The time it stands at.
func (self *importRoomTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// Moves it to now.
func (self *importRoomTestClock) set(now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = now
}

// A container whose root is a folder and whose programs are run.
type importRoomTestContainer struct {
	root  string
	gate  *importGateTestWorld
	run   func(spec *EnclaveContainerExec) int
	stops int
	// What a stop answers: something of it still runs.
	left error
}

// Runs the program at once and answers its exit.
func (self *importRoomTestContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	return &importRoomTestProcess{code: self.run(spec)}, nil
}

// A plan with nothing in it.
func (self *importRoomTestContainer) Plan() *EnclaveContainerPlan { return &EnclaveContainerPlan{} }

// The folder that stands for the root.
func (self *importRoomTestContainer) RootHandle() (*os.File, error) { return os.Open(self.root) }

// Counts the stop.
func (self *importRoomTestContainer) Stop(ctx context.Context) error { self.stops++; return self.left }

// The gate's listener in memory.
func (self *importRoomTestContainer) ListenInNamespace(network, address string) (net.Listener, error) {
	return self.gate.listen(network, address)
}

// A real one on the loopback: only streams are held in memory.
func (self *importRoomTestContainer) ListenPacketInNamespace(network, address string) (net.PacketConn, error) {
	return net.ListenPacket("udp", "127.0.0.1:0")
}

// The enclave's exits: the gate's public side, one archive, and the harness's publisher.
type importRoomTestExits struct {
	*importGateTestWorld
	check     *EgressAddressCheck
	publisher *importPackageTestPublisher
}

// The publisher's own addresses, else the gate's.
func (self *importRoomTestExits) PublicAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	if host == programImportPackageHost {
		return self.publisher.addresses, nil
	}
	return self.importGateTestWorld.PublicAddresses(ctx, host)
}

// An archive that names what it is of, at a synthetic host.
func (self *importRoomTestExits) PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error) {
	return []byte("archive of " + repository + " at " + commit), "root", "code.example", nil
}

// A resource that names its address.
func (self *importRoomTestExits) PublicResource(ctx context.Context, address string, limit int64) ([]byte, error) {
	return []byte("resource " + address), nil
}

// The check the test set.
func (self *importRoomTestExits) AddressCheck(context.Context) (*EgressAddressCheck, error) {
	return self.check, nil
}

// The gate's own dial, or the publisher's.
func (self *importRoomTestExits) DialPublic(ctx context.Context, host string, addresses []netip.Addr) (net.Conn, error) {
	if host == programImportPackageHost {
		return self.publisher.dial(addresses)
	}
	return self.dial(ctx, host, addresses)
}

// A driver whose harness is a row in a list.
type importRoomTestDriver struct {
	stateLock sync.Mutex
	starts    []*ProgramImportDriverStart
	agent     HarnessManageAgent
	done      chan struct{}
	attached  bool
	closed    bool
}

// Records the start and answers the agent it made.
func (self *importRoomTestDriver) StartImport(ctx context.Context, start *ProgramImportDriverStart) (ProgramImportDriven, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.starts = append(self.starts, start)
	self.agent = HarnessManageAgent{Name: start.Name, Id: NewId(), Model: start.Model, Run: NewId(), Status: AgentStateIdle}
	self.done = make(chan struct{})
	return self, nil
}

// The agent of the last start.
func (self *importRoomTestDriver) Agent() HarnessManageAgent { return self.agent }

// One command, as a harness lists it.
func (self *importRoomTestDriver) Commands() map[string]string {
	return map[string]string{"draw": "Draws a diagram"}
}

// Whether a person is attached.
func (self *importRoomTestDriver) Attached() bool { return self.attached }

// Closed once the agent is over.
func (self *importRoomTestDriver) Done() <-chan struct{} { return self.done }

// Notes the close.
func (self *importRoomTestDriver) Close() { self.closed = true }

// The person's vault in memory.
type importRoomTestVault struct {
	stateLock sync.Mutex
	files     map[string][]byte
	// What the next reads fail with, nil for none.
	unread error
}

// Keeps the content at its path, refused where it is not of size.
func (self *importRoomTestVault) write(ctx context.Context, vaultId Id, path string, content io.Reader, size int64) error {
	data, err := io.ReadAll(content)
	if err != nil || int64(len(data)) != size {
		return errors.Join(err, errors.New("the size is not the content's"))
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.files[vaultId.String()+" "+path] = data
	return nil
}

// The content at path, or the error every read gives.
func (self *importRoomTestVault) read(ctx context.Context, vaultId Id, path string, limit int64, out io.Writer) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unread != nil {
		return self.unread
	}
	data, ok := self.files[vaultId.String()+" "+path]
	if !ok {
		return ErrEvsPathAbsent
	}
	_, err := out.Write(data)
	return err
}

// Drops the paths.
func (self *importRoomTestVault) erase(ctx context.Context, vaultId Id, paths ...string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, path := range paths {
		delete(self.files, vaultId.String()+" "+path)
	}
	return nil
}

// What the import's owner answers its enclave.
type importRoomTestHost struct {
	run  ProgramImportExecution
	held chan struct{}
}

// The one run, copied.
func (self *importRoomTestHost) CurrentImportRun(context.Context) (*ProgramImportExecution, error) {
	run := self.run
	return &run, nil
}

// main alone is protected.
func (self *importRoomTestHost) ImportBranchProtected(ctx context.Context, repoId Id, branch string) (bool, error) {
	return branch == "main", nil
}

// Never.
func (self *importRoomTestHost) ImportReachesOut(context.Context) bool { return false }

// Waits while the write is held, and refuses the one name.
func (self *importRoomTestHost) ConsumeImportWrite(ctx context.Context, request ProgramImportWrite, digest ProgramSha256) (*ProgramImportWriteUse, error) {
	if request.Name == "refused" {
		return nil, ErrProgramImportHeld
	}
	resume := programImportWait(ctx)
	if self.held != nil {
		select {
		case <-self.held:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &ProgramImportWriteUse{RequestId: request.RepoId, Digest: digest}, resume()
}

// The branch and its new tip, as one line.
func (self *importRoomTestHost) ImportBranchPushed(ctx context.Context, run ProgramImportExecution, repoId Id, branch string, tip EvsGitOid) string {
	return branch + " at " + tip.String()
}

// One import between its two ends.
type importRoomsTestWorld struct {
	// The enclave's.
	clock   importRoomTestClock
	t       *testing.T
	ctx     context.Context
	rooms   *ProgramImportRooms
	room    *ProgramImportRoom
	writes  *ProgramImportWritesHolder
	driver  *importRoomTestDriver
	vault   *importRoomTestVault
	gate    *importGateTestWorld
	claim   programImportClaim
	target  EnclaveLifecycleTarget
	running bool
	stopped int
	layer   string
	// What each program of the container's does; absent, it succeeds.
	programs map[string]func(root string, spec *EnclaveContainerExec) int
	ran      []string
	setups   []*importRoomTestContainer
	// How many times the agents' container started, and what the stop of a setup's container answers.
	agents int
	left   error
	// Whom Claude Code comes from.
	publisher *importPackageTestPublisher
	// What the daemon's own disk still held as the room last refused a call, before the answer went out.
	refusedHolding []string
	// The gateway grants a room asked for again, and what refuses them.
	grants     []string
	grantError error
	// Whether the calling device is the import's person's.
	mine bool
	// The agents the enclave's calls were to be charged to, and what binding one answers.
	billed  []Id
	billing error
	// The calling device stops being the person's as the agent is bound.
	lost bool
}

// Whether the device that calls room is the person's. The answer may be long in coming, so nothing may ask while it
// holds the room's state, which this takes to show it.
func (self *importRoomsTestWorld) authorized(room *ProgramImportRoom) bool {
	room.stateLock.Lock()
	defer room.stateLock.Unlock()
	return self.mine
}

// Records whose bill it was, and fails as the test set.
func (self *importRoomsTestWorld) bill(agentId Id) error {
	self.billed = append(self.billed, agentId)
	self.mine = self.mine && !self.lost
	return self.billing
}

// A launching source that says which client an incarnation enrolled as.
type importRoomsTestPeerSource struct {
	EnclaveProvisionSource
	dispatcher *Subprotocol
	clientId   Id
}

// The one client, whichever incarnation is asked for.
func (self *importRoomsTestPeerSource) RoomPeer(context.Context, EnclaveLifecycleTarget) (*Subprotocol, Id, error) {
	return self.dispatcher, self.clientId, nil
}

// The owner's device reaches an import's room at the client its enclave enrolled as, whose Hello names that enclave. A
// client that is another Sidecar's gets no stream, nor does a device that is not the sponsor's.
func TestProgramImportRoomsOpenTheEnclavesClient(t *testing.T) {
	network := newTestEnclaveNet(t)
	incarnation := network.incarnation("import agents")
	network.mustPost(network.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, network.enclaveAdmission(incarnation, network.member, testConfigId("import")))
	state := network.log.State()

	pair := newTestRpcPair(t)
	pair.authority = newTestAdmissionAuthority()
	add := func(sidecarId Id) *testRpcSide {
		identity := newTestRpcIdentity()
		identity.sidecarId = sidecarId
		pair.authority.admit(identity.sidecarId, identity.identitySeed, nil)
		return pair.add(identity, nil)
	}
	owner, room, stranger := add(network.sponsorDevice.sidecarId), add(incarnation.sidecarId), add(NewId())
	opened, misdirected := testStreamAccepting(t, room, programImportRoomTarget), testStreamAccepting(t, stranger, programImportRoomTarget)

	open := func(deviceId Id, client *testRpcSide) (net.Conn, error) {
		instance, _, _ := enrolledInstance(t)
		device := &Sidecar{identity: &SidecarIdentity{NetworkId: testNetworkId, SidecarId: deviceId}}
		device.authorities.authority = &testEnclaveAdmitAuthority{testActAuthority: newTestActAuthority(), state: state}
		rooms, err := NewProgramImportRooms(&ProgramImportRoomsArgs{
			Settings: DefaultProgramImportRoomsSettings(), Device: device, Source: &importRoomsTestPeerSource{dispatcher: owner.subprotocol, clientId: Id(client.clientId)},
			Image: func() *ProgramImportRoomsImage { return nil },
			vault: &importRoomTestVault{files: map[string][]byte{}}, store: instance.Store(&testNetworkId), clock: &importRoomsTestTime{now: time.UnixMilli(state.TimeMs())},
		})
		if err != nil {
			t.Fatal(err)
		}
		return rooms.args.open(t.Context(), EnclaveLifecycleTarget{EnclaveId: testConfigId("import"), SidecarId: incarnation.sidecarId, Incarnation: 1})
	}
	conn, err := open(network.sponsorDevice.sidecarId, room)
	if err != nil {
		t.Fatalf("the sponsor's device: %v", err)
	}
	defer conn.Close()
	if incoming := testAwait(t, opened, "the room's stream"); incoming.Target != programImportRoomTarget || incoming.Peer == nil || incoming.Peer.SidecarId != network.sponsorDevice.sidecarId {
		t.Fatalf("the room was opened as %+v", incoming)
	}
	if _, err := open(network.sponsorDevice.sidecarId, stranger); !errors.Is(err, ErrProgramImportUnavailable) {
		t.Errorf("another Sidecar's client: %v", err)
	}
	if _, err := open(network.owner.sidecarId, room); !errors.Is(err, ErrProgramImportUnavailable) {
		t.Errorf("a device that is not the sponsor's: %v", err)
	}
	if len(opened)+len(misdirected) != 0 {
		t.Error("a refused call opened a stream")
	}
}

// A clock that stands.
type importRoomsTestTime struct {
	RealClock
	now time.Time
}

// The time it stands at.
func (self *importRoomsTestTime) Now() time.Time { return self.now }

// That import: the rooms on the person's device, the enclave's side beside them.
func newImportRoomsTestWorld(t *testing.T) *importRoomsTestWorld {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	enclaveId, networkId, deviceId := NewId(), testNetworkId, NewId()
	self := &importRoomsTestWorld{
		t: t, ctx: t.Context(), publisher: newImportPackageTestPublisher(t), driver: &importRoomTestDriver{}, vault: &importRoomTestVault{files: map[string][]byte{}}, running: true, mine: true,
		// ur install, which writes sidecar's hooks into the harness's own settings
		programs: map[string]func(string, *EnclaveContainerExec) int{"ur": func(root string, spec *EnclaveContainerExec) int {
			os.MkdirAll(filepath.Join(root, "home/agent/.claude"), 0o755)
			return boolCode(os.WriteFile(filepath.Join(root, "home/agent/.claude/settings.json"), []byte(`{"gateway":true,"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/usr/local/bin/ur hook claude"}]}]}}`), 0o600) == nil)
		}},
		target: EnclaveLifecycleTarget{EnclaveId: enclaveId, SidecarId: NewId(), Incarnation: 1},
		claim: programImportClaim{
			networkId: networkId, deviceId: deviceId, memberId: NewId(), enclaveId: enclaveId, agentId: NewId(), effectKey: ProgramSha256{1},
			image: ProgramSha256{2}, name: "sketch", vaultId: NewId(),
		},
	}
	rooms, err := NewProgramImportRooms(&ProgramImportRoomsArgs{
		Settings: DefaultProgramImportRoomsSettings(), Device: &Sidecar{identity: &SidecarIdentity{NetworkId: networkId, SidecarId: deviceId}},
		Source: &struct{ EnclaveProvisionSource }{},
		Image: func() *ProgramImportRoomsImage {
			return &ProgramImportRoomsImage{Root: ProgramSha256{2}, Skills: []string{}}
		},
		vault: self.vault, store: instance.Store(&testNetworkId), clock: RealClock{},
		open: func(ctx context.Context, target EnclaveLifecycleTarget) (net.Conn, error) {
			near, far := net.Pipe()
			room := self.room
			if err := room.Serve(far, func(context.Context) bool { return self.authorized(room) }); err != nil {
				near.Close()
				return nil, err
			}
			return near, nil
		},
		card: func(ctx context.Context, enclaveId Id) (*EnclaveKeeperCard, error) {
			return &EnclaveKeeperCard{Target: self.target, Running: self.running}, nil
		},
		stop:  func(ctx context.Context, enclaveId Id) error { self.stopped++; return nil },
		check: func(ctx context.Context) (*EgressAddressCheck, error) { return importGateTestCheck(t), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	self.rooms = rooms
	self.start(1)
	return self
}

// Starts an incarnation of the import's enclave with an empty disk.
func (self *importRoomsTestWorld) start(incarnation uint64) {
	self.t.Helper()
	self.target.Incarnation = incarnation
	self.clock.set(time.Unix(1_800_000_000, 0))
	self.layer = filepath.Join(self.t.TempDir(), "layer")
	if err := os.Mkdir(self.layer, 0o755); err != nil {
		self.t.Fatal(err)
	}
	self.gate = &importGateTestWorld{
		listeners: map[string]*importGateTestListener{},
		answers:   map[string][]netip.Addr{"registry.example": {netip.MustParseAddr("203.0.113.7")}},
		serve: func(conn net.Conn) {
			defer conn.Close()
			io.ReadFull(conn, make([]byte, 4))
			conn.Write([]byte("package"))
		},
	}
	self.host(incarnation)
}

// Hosts the import's room over the disk as it is, as the enclave's daemon does each time it begins.
func (self *importRoomsTestWorld) host(incarnation uint64) {
	self.t.Helper()
	container := func() *importRoomTestContainer {
		root := self.layer
		return &importRoomTestContainer{root: root, gate: self.gate, run: func(spec *EnclaveContainerExec) int {
			self.ran = append(self.ran, spec.User+" "+strings.Join(spec.Argv, " "))
			if program := self.programs[spec.Argv[0]]; program != nil {
				return program(root, spec)
			}
			return 0
		}}
	}
	var err error
	if self.writes, err = (&ProgramSettings{}).ReserveProgramImport(RealClock{}); err != nil {
		self.t.Fatal(err)
	}
	settings := DefaultProgramImportRoomSettings()
	self.room, err = NewProgramImportRoom(self.ctx, &ProgramImportRoomArgs{
		Settings: settings, EnclaveId: self.target.EnclaveId, Incarnation: incarnation, Authorize: func(context.Context, Id) bool { return self.mine },
		Exits:     &importRoomTestExits{importGateTestWorld: self.gate, check: importGateTestCheck(self.t), publisher: self.publisher},
		LayerPath: self.layer, ScratchPath: filepath.Join(self.t.TempDir(), "scratch"), ResolverAddress: netip.MustParseAddr("127.83.0.1"),
		StartSetup: func(ctx context.Context) (ProgramImportRoomContainer, error) {
			setup := container()
			setup.left = self.left
			self.setups = append(self.setups, setup)
			return setup, nil
		},
		StartAgents: func(ctx context.Context) (ProgramImportRoomContainer, *EnclaveDaemonService, error) {
			if len(self.setups) != 0 && self.setups[len(self.setups)-1].stops != 1 {
				self.t.Error("the agents' container started beside setup's")
			}
			self.agents++
			return container(), &EnclaveDaemonService{Done: make(chan struct{}), Close: func() {}}, nil
		},
		packageRoots: self.publisher.roots,
		Refused: func(op string, err error) {
			self.refusedHolding = self.scratchFiles()
			self.t.Logf("the room refused %s: %v", op, err)
		},
		Driver: self.driver, Writes: self.writes, Clock: &self.clock, Egress: func() EnclaveEgressMode { return "auto" }, Holds: func() map[Id]uint64 { return map[Id]uint64{} },
		Billing: func(agentId Id) error { return self.bill(agentId) },
		Grant: func(ctx context.Context, harness string) error {
			self.grants = append(self.grants, fmt.Sprintf("%s of incarnation %d after %d starts", harness, incarnation, len(self.driver.starts)))
			return self.grantError
		},
		ReadVault: func(ctx context.Context, vaultId Id, path string, out io.Writer) error {
			return self.vault.read(ctx, vaultId, path, 0, out)
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(self.room.Close)
}

// The pack every case installs: a setup, a skill, and a server that is left off.
func importRoomsTestPack() (map[string][]byte, []string) {
	return map[string][]byte{
		"setup.sh": []byte("#!/bin/sh\n"), "skills/draw/SKILL.md": []byte("---\nname: draw\n---\n\nDraw.\n"), ".mcp.json": []byte(`{"mcpServers":{"paint":{"command":"paint"}}}`),
	}, []string{"setup.sh"}
}

// Reserves the import's room, which must succeed.
func (self *importRoomsTestWorld) reserve() programImportLease {
	self.t.Helper()
	lease, err := self.rooms.importReserve(self.ctx, self.claim)
	if err != nil {
		self.t.Fatal(err)
	}
	return lease
}

// Runs the second phase, whose network log the owner keeps.
func (self *importRoomsTestWorld) setup(guest ProgramImportEnclave) ([]ProgramImportUsage, error) {
	pack, executable := importRoomsTestPack()
	network := &ProgramImportNetwork{resolver: guest, check: guest.AddressCheck(), allowed: []string{"registry.example"}, lookups: map[string]*importLookup{}, usageMaxCount: 8}
	err := guest.Setup(self.ctx, &ProgramImportSetup{
		Pack: pack, Executable: executable, Script: "./setup.sh", Network: network, Environment: map[string]string{"STYLE": "plain"}, harness: self.publisher.row,
	})
	return network.close(), err
}

// Installs the import in guest, with a fixed command and environment.
func (self *importRoomsTestWorld) install(guest ProgramImportEnclave) error {
	return guest.Install(self.ctx, &ProgramImportInstall{
		Command: []string{"ur", "install", "claude", "--gateway"}, Workspace: "/work", Model: "engy-kimi-3-high", Egress: "default",
		Environment: map[string]string{"STYLE": "plain"},
		Items:       []ProgramImportItem{{Path: "skills/draw/SKILL.md", Kind: "skill", Name: "draw", Enabled: true}},
		Off:         []ProgramImportItem{{Path: ".mcp.json:paint", Kind: "server", Name: "paint"}},
		Trust: map[string]string{
			".claude.json":          `{"projects":{"/work":{"hasTrustDialogAccepted":true}}}`,
			"managed-settings.json": `{"allowManagedHooksOnly":true}`,
		},
	})
}

// Sets the import up whole and answers its snapshot and seal.
func (self *importRoomsTestWorld) get() (ProgramSha256, ProgramSha256) {
	self.t.Helper()
	guest, err := self.reserve().setupGuest(self.ctx, self.target)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := self.setup(guest); err != nil {
		self.t.Fatal(err)
	}
	if err := self.install(guest); err != nil {
		self.t.Fatal(err)
	}
	config, err := guest.Configuration(self.ctx)
	if err != nil {
		self.t.Fatal(err)
	}
	seal, err := importConfigurationSeal(config)
	if err != nil {
		self.t.Fatal(err)
	}
	snapshot, err := guest.Snapshot(self.ctx, programImportSnapshotPath(self.target.EnclaveId), seal)
	if err != nil {
		self.t.Fatal(err)
	}
	return snapshot, seal
}

// The text of a file in the enclave's layer.
func (self *importRoomsTestWorld) text(name string) string {
	self.t.Helper()
	data, err := os.ReadFile(filepath.Join(self.layer, name))
	if err != nil {
		self.t.Fatal(err)
	}
	return string(data)
}

// Checks an install by its snapshot and seal, as the page does once it is ready.
func (self *importRoomsTestWorld) checkInstall(snapshot, seal ProgramSha256) error {
	self.t.Helper()
	guest, err := self.rooms.importGuest(self.ctx, self.target, NewId())
	if err != nil {
		self.t.Fatal(err)
	}
	return (&ProgramImportProgress{Phase: "ready", Reference: &ProgramImportReference{Snapshot: snapshot.String()}, Seal: seal}).CheckInstall(self.ctx, guest)
}

// The four phases, in a room whose setup reaches one host and whose agents' container holds only what is on.
func TestProgramImportRoomsSetup(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.programs["./setup.sh"] = func(root string, spec *EnclaveContainerExec) int {
		if spec.User != "root" || spec.Dir != "/work/pack" || !slices.Contains(spec.Env, "STYLE=plain") || !slices.Contains(spec.Env, "HOME=/home/agent") {
			t.Error(spec.User, spec.Dir, spec.Env)
		}
		if code, _ := world.gate.ask(t, dnsmessage.TypeA, "elsewhere.example"); code == dnsmessage.RCodeSuccess {
			t.Error("setup resolved a host the person did not approve")
		}
		_, addresses := world.gate.ask(t, dnsmessage.TypeA, "registry.example")
		conn, err := world.gate.connect(netip.AddrPortFrom(addresses[0], 443).String())
		if err != nil {
			t.Error(err)
			return 1
		}
		defer conn.Close()
		conn.Write(binary.BigEndian.AppendUint32(nil, 1))
		data, _ := io.ReadAll(conn)
		return boolCode(os.WriteFile(filepath.Join(root, "home/agent/tool"), data, 0o600) == nil)
	}

	guest, err := world.reserve().setupGuest(world.ctx, world.target)
	if err != nil {
		t.Fatal(err)
	}
	if data, root, host, err := guest.PublicArchive(world.ctx, "code.example/sketch", "c0ffee", 1024*1024); err != nil || root != "root" || host != "code.example" || string(data) != "archive of code.example/sketch at c0ffee" {
		t.Fatal(string(data), root, host, err)
	}
	usage, err := world.setup(guest)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(usage, []ProgramImportUsage{{Host: "elsewhere.example", Denied: true}, {Host: "registry.example", Bytes: 11}}) &&
		!slices.Equal(usage, []ProgramImportUsage{{Host: "registry.example", Bytes: 11}, {Host: "elsewhere.example", Denied: true}}) {
		t.Fatal("the owner's log is", usage)
	}
	if world.text("home/agent/tool") != "package" || world.setups[0].stops != 1 {
		t.Fatal("setup's own container", world.setups[0].stops)
	}
	if err := world.install(guest); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(world.ran, []string{"root ./setup.sh", "root chown -Rh 1000:1000 /home/agent", "1000:1000 ur install claude --gateway"}) {
		t.Fatal(world.ran)
	}
	if world.text("home/agent/.claude/skills/draw/SKILL.md") != world.text("work/pack/skills/draw/SKILL.md") || strings.Contains(world.text("home/agent/.claude.json"), "paint") ||
		world.text("etc/claude-code/managed-settings.json") != `{"allowManagedHooksOnly":true,"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/usr/local/bin/ur hook claude"}]}]}}` || !strings.Contains(world.text("etc/passwd"), "agent:x:1000:1000") {
		t.Fatal("the installed files")
	}
	config, err := guest.Configuration(world.ctx)
	if err != nil || string(config["managed-settings.json"]) != `{"allowManagedHooksOnly":true}` {
		t.Fatal(config, err)
	}
	seal, err := importConfigurationSeal(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(world.driver.starts) != 0 {
		t.Fatal("the agent started before its snapshot")
	}
	snapshot, err := guest.Snapshot(world.ctx, programImportSnapshotPath(world.target.EnclaveId), seal)
	if err != nil {
		t.Fatal(err)
	}
	if len(world.driver.starts) != 1 || world.driver.starts[0].Name != "sketch" || world.driver.starts[0].Harness != "claude" || world.driver.starts[0].User != "1000:1000" {
		t.Fatal(world.driver.starts)
	}
	seen, err := world.rooms.importObservation(world.ctx, world.target, "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	if !seen.restored || !seen.tainted || !seen.gatewayOnly || seen.snapshot != snapshot || seen.seal != seal || seen.agent.Name != "sketch" ||
		seen.billingAgentId != world.claim.agentId || seen.memberId != world.claim.memberId || seen.egress != "auto" || seen.commands["draw"] == "" || seen.holds == nil {
		t.Fatalf("%+v", seen)
	}
	if again, err := world.rooms.importObservation(world.ctx, world.target, "2026-12"); err != nil || again.revision != seen.revision {
		t.Fatal("an unchanged import changed its revision", err)
	}
	archive, err := world.rooms.importArchive(world.ctx, world.target, NewId(), snapshot, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := DefaultProgramSettings().readImportTree(archive, "")
	pack, _ := importRoomsTestPack()
	if err != nil || len(tree) != len(pack) || !tree["setup.sh"].executable || !bytes.Equal(tree[".mcp.json"].data, pack[".mcp.json"]) {
		t.Fatal(tree, err)
	}
}

// Exit code 0 for true.
func boolCode(ok bool) int {
	if ok {
		return 0
	}
	return 1
}

// A later start is what Get left: the archive checked before it is unpacked, the seal checked before the agent runs.
func TestProgramImportRoomsRestore(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.programs["./setup.sh"] = func(root string, spec *EnclaveContainerExec) int {
		return boolCode(os.WriteFile(filepath.Join(root, "home/agent/tool"), []byte("built"), 0o700) == nil)
	}
	snapshot, seal := world.get()
	if err := world.checkInstall(snapshot, seal); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(world.layer, "work/pack/skills/draw/SKILL.md"), []byte("Draw something else."), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := world.checkInstall(snapshot, seal); err == nil || err.Error() != "changed since import" {
		t.Fatal("a changed pack passed", err)
	}
	world.running = false
	stopped, err := world.rooms.importObservation(world.ctx, world.target, "2026-12")
	if err != nil || stopped.restored || stopped.snapshot != snapshot || stopped.revision == (Id{}) || stopped.holds == nil {
		t.Fatalf("%+v %v", stopped, err)
	}
	world.room.Close()
	world.running = true
	world.start(2)
	if next, err := world.rooms.importRestore(world.ctx, world.target, snapshot); err != nil || next != snapshot {
		t.Fatal(next, err)
	}
	// setup's own install makes its incarnation's grant, and a later incarnation has none until its room asks
	if !slices.Equal(world.grants, []string{"claude of incarnation 2 after 1 starts"}) {
		t.Fatal("the gateway grants", world.grants)
	}
	if world.text("home/agent/tool") != "built" || !strings.Contains(world.text("work/pack/skills/draw/SKILL.md"), "Draw.\n") || len(world.driver.starts) != 2 {
		t.Fatal("the restored files", len(world.driver.starts))
	}
	if err := world.checkInstall(snapshot, seal); err != nil {
		t.Fatal(err)
	}
	if _, err := world.rooms.importRestore(world.ctx, world.target, snapshot); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("one incarnation restored twice", err)
	}
	if err := world.rooms.importErase(world.ctx, world.target, snapshot); err != nil || len(world.vault.files) != 0 {
		t.Fatal(err, len(world.vault.files))
	}
	if _, err := world.rooms.importObservation(world.ctx, world.target, "2026-12"); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("a removed import is still observed", err)
	}
	if _, err := world.rooms.importReserve(world.ctx, world.claim); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("a removed import's enclave was taken up again", err)
	}
}

// An import whose harness gets no gateway grant is not started, since not one of its turns would reach a model.
func TestProgramImportRoomsRestoreWithoutGrant(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	snapshot, _ := world.get()
	world.room.Close()
	world.start(2)
	world.grantError = ErrHarnessConfigUnavailable
	_, err := world.rooms.importRestore(world.ctx, world.target, snapshot)
	if err == nil || len(world.driver.starts) != 1 || len(world.grants) != 1 {
		t.Fatal(err, len(world.driver.starts), world.grants)
	}
	if failure := importRestoreFailure(err); failure != "start" {
		t.Fatalf("shown as a failed %s: %v", failure, err)
	}
}

// Every step of a setup has the minutes its values name, which its caller holds, and none a shorter bound of its own: what
// a restore may take is StepTimeout's.
func TestProgramImportRoomsSetupTime(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.rooms.settings.StepTimeout = time.Nanosecond
	world.get()
}

// A room that never answers holds the message that woke its import no longer than the room and a step may take (K-123).
func TestProgramImportRoomsRestoreEnds(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	snapshot, _ := world.get()
	world.room.Close()
	world.start(2)
	clock := newHarnessTestClock()
	world.rooms.args.clock = clock
	entered := make(chan struct{})
	world.rooms.args.open = func(ctx context.Context, target EnclaveLifecycleTarget) (net.Conn, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	answers := make(chan error, 1)
	go func() {
		_, err := world.rooms.importRestore(world.ctx, world.target, snapshot)
		answers <- err
	}()
	<-entered
	settings := DefaultProgramImportRoomsSettings()
	clock.Advance(settings.ReachTimeout + settings.StepTimeout)
	if err := <-answers; !errors.Is(err, ErrHarnessWaitDeadline) || !errors.Is(err, ErrProgramImportUnavailable) || importRestoreFailure(err) != "start" {
		t.Fatalf("a restore its room never answered: %v", err)
	}
}

// A snapshot that is not the one installed is not unpacked, and starts nothing.
func TestProgramImportRoomsTamperedSnapshot(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	snapshot, _ := world.get()
	key := world.claim.vaultId.String() + " " + programImportSnapshotPath(world.target.EnclaveId)
	world.vault.files[key][len(world.vault.files[key])/2] ^= 1
	world.room.Close()
	world.start(2)
	if _, err := world.rooms.importRestore(world.ctx, world.target, snapshot); !errors.Is(err, ErrProgramImportSnapshot) || importRestoreFailure(err) != "snapshot" {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(world.layer); err != nil || len(entries) != 0 || len(world.driver.starts) != 1 {
		t.Fatal("a changed snapshot was unpacked", entries, err)
	}
	if seen, err := world.rooms.importObservation(world.ctx, world.target, "2026-12"); err != nil || seen.restored || seen.agent.Name != "" {
		t.Fatalf("%+v %v", seen, err)
	}
}

// A vault that could not be read says nothing of the snapshot: the start failed, and its page offers Retry and no Set up
// again. One that says the snapshot is gone, or is not what was written, does.
func TestProgramImportRoomsUnreadVault(t *testing.T) {
	for _, sample := range []struct {
		err  error
		want string
	}{
		{err: errors.New("dial tcp: no route to host"), want: "start"}, {err: ErrEvsHolderOffline, want: "start"}, {err: &os.PathError{Op: "write", Path: "archive", Err: syscall.ENOSPC}, want: "start"},
		{err: ErrEvsPathAbsent, want: "snapshot"}, {err: fmt.Errorf("%w: a record cut short", ErrEvsSealInvalid), want: "snapshot"}, {err: ErrEvsErased, want: "snapshot"}, {err: ErrEvsObjectMissing, want: "snapshot"},
	} {
		world := newImportRoomsTestWorld(t)
		snapshot, _ := world.get()
		world.room.Close()
		world.start(2)
		world.vault.unread = sample.err
		if _, err := world.rooms.importRestore(world.ctx, world.target, snapshot); err == nil || importRestoreFailure(err) != sample.want || len(world.driver.starts) != 1 {
			t.Errorf("a vault that answers %v failed the %s, want the %s (%v)", sample.err, importRestoreFailure(err), sample.want, err)
		}
	}
}

// A snapshot whose files are not those the seal was made of starts nothing, and is what the page names.
func TestProgramImportRoomsOtherSeal(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	snapshot, _ := world.get()
	record, err := world.rooms.record(world.target.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	record.Seal = ProgramSha256{1}.String()
	if err := world.rooms.save(record); err != nil {
		t.Fatal(err)
	}
	world.room.Close()
	world.start(2)
	if _, err := world.rooms.importRestore(world.ctx, world.target, snapshot); importRestoreFailure(err) != "snapshot" || len(world.driver.starts) != 1 {
		t.Fatal(err, len(world.driver.starts))
	}
}

// A setup that fails says so and what it reached, leaves nothing to install into, and its rollback stops the enclave
// and keeps the import from being set up again there.
func TestProgramImportRoomsSetupFails(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.programs["./setup.sh"] = func(string, *EnclaveContainerExec) int {
		world.gate.ask(t, dnsmessage.TypeA, "elsewhere.example")
		return 3
	}
	lease := world.reserve()
	guest, err := lease.setupGuest(world.ctx, world.target)
	if err != nil {
		t.Fatal(err)
	}
	usage, err := world.setup(guest)
	if !errors.Is(err, ErrProgramImportSetupFailed) || strings.Contains(err.Error(), "setup.sh") {
		t.Fatal(err)
	}
	if !slices.Contains(usage, ProgramImportUsage{Host: "elsewhere.example", Denied: true}) || world.setups[0].stops != 1 {
		t.Fatal(usage, world.setups[0].stops)
	}
	if err := world.install(guest); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("a failed setup was installed", err)
	}
	if err := lease.rollback(world.ctx); err != nil || world.stopped != 1 {
		t.Fatal(err, world.stopped)
	}
	if _, err := lease.setupGuest(world.ctx, world.target); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("a rolled back import was set up again", err)
	}
	if _, err := world.rooms.importReserve(world.ctx, world.claim); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("a rolled back import was reserved again", err)
	}
}

// A release with no driver for an import's harness refuses at setup, before anything of the pack runs.
func TestProgramImportRoomsNoDriver(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.room.args.Driver = nil
	guest, err := world.reserve().setupGuest(world.ctx, world.target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.setup(guest); !errors.Is(err, ErrProgramImportNoDriver) || len(world.setups) != 0 {
		t.Fatal(err, len(world.setups))
	}
}

// Another person's device, another incarnation and another enclave are refused, each before anything starts.
func TestProgramImportRoomsStrangers(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	observed := &programImportRoomObservation{}
	world.mine = false
	if err := world.rooms.call(world.ctx, world.target, programImportOpObserve, struct{}{}, nil, nil, 0, observed); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal(err)
	}
	world.mine = true
	for _, target := range []EnclaveLifecycleTarget{
		{EnclaveId: world.target.EnclaveId, SidecarId: world.target.SidecarId, Incarnation: 2}, {EnclaveId: NewId(), SidecarId: world.target.SidecarId, Incarnation: 1},
	} {
		if err := world.rooms.call(world.ctx, target, programImportOpObserve, struct{}{}, nil, nil, 0, observed); !errors.Is(err, ErrProgramImportChanged) {
			t.Fatal(err)
		}
		// a refusal reaches a caller that is still sending
		if err := world.rooms.call(world.ctx, target, programImportOpSetup, struct{}{}, bytes.NewReader(make([]byte, 1024*1024)), nil, 0, nil); !errors.Is(err, ErrProgramImportChanged) {
			t.Fatal("with a body", err)
		}
	}
	for _, incoming := range []*StreamIncoming{
		nil, {Target: programImportRoomTarget}, {Target: "ur/other", Peer: &SubprotocolPeerIdentity{SidecarId: NewId()}},
		{Target: programImportRoomTarget, Edge: true, Peer: &SubprotocolPeerIdentity{SidecarId: NewId()}},
		{Target: programImportRoomTarget, Peer: &SubprotocolPeerIdentity{SidecarId: NewId(), Restricted: true}},
		{Target: programImportRoomTarget, Peer: &SubprotocolPeerIdentity{SidecarId: NewId()}, Metadata: []byte{1}},
	} {
		if err := world.room.Accept(world.ctx, incoming); !errors.Is(err, ErrProgramImportUnavailable) {
			t.Fatal("a stream was taken", incoming)
		}
	}
	if len(world.setups) != 0 {
		t.Fatal("something started")
	}
}

// Every write of the import's container goes to its owner while the owner's link stands, and is refused before it and
// after it.
func TestProgramImportRoomsRuntime(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.get()
	member := &Sidecar{settings: &SidecarSettings{Program: &ProgramSettings{importReserved: world.writes.current}}}
	if scope := member.ProgramImportWrites(); scope == nil || scope.host != nil {
		t.Fatal("a room with no owner's link does not refuse", scope)
	}
	entryId, programId, repoId := NewId(), NewId(), NewId()
	host := &importRoomTestHost{run: ProgramImportExecution{EntryId: entryId, ProgramId: programId, RunId: NewId(), EnclaveId: world.target.EnclaveId, Incarnation: 1, Tainted: true}, held: make(chan struct{})}
	scope := &ProgramImportWrites{name: "sketch", entryId: entryId, programId: programId, enclaveId: world.target.EnclaveId, networkId: world.claim.networkId, host: host}
	binding := programImportBinding{EnclaveId: world.target.EnclaveId, Incarnation: 1}
	paid := errors.New("the month is spent")
	var refusal error
	unlinked := func() bool {
		t.Helper()
		seen, err := world.rooms.importObservation(world.ctx, world.target, "2026-12")
		if err != nil || !seen.restored {
			t.Fatal(seen, err)
		}
		return seen.unlinked
	}
	payments := programImportPayments{check: func(context.Context) error { return refusal }, wake: func(context.Context, *programImportWake) error { return nil }}
	settings := &ProgramSettings{importWrites: func() *ProgramImportWrites { return scope }}
	if err := world.rooms.bindImportRuntime(world.ctx, binding, settings); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("a runtime was bound with no payments", err)
	}
	if err := world.rooms.bindImportPayments(world.ctx, binding, payments); err != nil {
		t.Fatal(err)
	}
	// no link stands, and so no turn starts, where the enclave's calls cannot be charged to the import's own agent
	world.billing = ErrProgramImportBilling
	if err := world.rooms.bindImportRuntime(world.ctx, binding, settings); err == nil {
		t.Fatal("a runtime was bound without the import's billing agent")
	}
	world.billing = nil
	// nor for a device that the policy took out while that agent was being bound
	world.lost = true
	if err := world.rooms.bindImportRuntime(world.ctx, binding, settings); err == nil {
		t.Fatal("a runtime was bound for a device that is not the person's any more")
	}
	world.lost, world.mine = false, true
	if !unlinked() {
		t.Fatal("a ready room that takes no turn yet does not say so")
	}
	for range 2 {
		if err := world.rooms.bindImportRuntime(world.ctx, binding, settings); err != nil {
			t.Fatal(err)
		}
	}
	if unlinked() {
		t.Fatal("a linked room says it takes no turn")
	}
	if !slices.Equal(world.billed, []Id{world.claim.agentId, world.claim.agentId, world.claim.agentId}) {
		t.Fatal("the enclave's calls were charged to", world.billed)
	}
	bound := member.ProgramImportWrites()
	if bound == nil || bound.host == nil || bound.name != "sketch" || bound.entryId != entryId || bound.programId != programId || bound.enclaveId != world.target.EnclaveId {
		t.Fatalf("%+v", bound)
	}
	if bound.owner == nil || !bound.owner(t.Context(), world.claim.agentId) {
		t.Fatal("the room does not know which devices are its person's")
	}
	run, err := bound.host.CurrentImportRun(world.ctx)
	if err != nil || *run != host.run {
		t.Fatal(run, err)
	}
	for branch, want := range map[string]bool{"main": true, "sketch/1": false} {
		if protected, err := bound.host.ImportBranchProtected(world.ctx, repoId, branch); err != nil || protected != want {
			t.Fatal(branch, protected, err)
		}
	}
	if bound.host.ImportReachesOut(world.ctx) {
		t.Fatal("the owner's answer was not taken")
	}
	waited := make(chan struct{})
	ctx := WithProgramImportWait(world.ctx, func(ctx context.Context) func() error { close(waited); return ctx.Err })
	go func() { <-waited; close(host.held) }()
	if use, err := bound.host.ConsumeImportWrite(ctx, ProgramImportWrite{Name: "push", RepoId: repoId}, ProgramSha256{7}); err != nil || use.RequestId != repoId || use.Digest != (ProgramSha256{7}) {
		t.Fatal(use, err)
	}
	if _, err := bound.host.ConsumeImportWrite(world.ctx, ProgramImportWrite{Name: "refused"}, ProgramSha256{7}); !errors.Is(err, ErrProgramImportHeld) {
		t.Fatal(err)
	}
	if said := bound.host.(*programImportRoomHost).ImportBranchPushed(world.ctx, *run, repoId, "sketch/1", EvsGitOid{}); !strings.HasPrefix(said, "sketch/1 at ") {
		t.Fatal(said)
	}
	check := world.driver.starts[0].Check
	if err := check(world.ctx); err != nil {
		t.Fatal(err)
	}
	if refusal = errors.Join(ErrProgramImportBudget, paid); !errors.Is(check(world.ctx), ErrProgramImportBudget) {
		t.Fatal("a turn started past the month")
	}
	// the enclave says why its owner refused a turn. One of an older release asks for no reason and is told of the budget
	// in the words it has, as it was before
	for _, reason := range []error{ErrProgramImportBudget, ErrProgramImportBudgetHeld, ErrProgramImportBudgetOther} {
		refusal = errors.Join(reason, paid)
		if err := check(world.ctx); err == nil || err.Error() != reason.Error() {
			t.Errorf("a turn refused because %q was said to be refused because %v", reason, err)
		}
		if err := bound.host.(*programImportRoomHost).ask(world.ctx, programImportAskCheck, struct{}{}, nil); err != ErrProgramImportBudget {
			t.Errorf("an older enclave whose turn was refused because %q was told %v", reason, err)
		}
	}
	world.rooms.stateLock.Lock()
	link := world.rooms.links[world.target.EnclaveId]
	world.rooms.stateLock.Unlock()
	world.rooms.unbind(world.target.EnclaveId)
	<-link.done
	if _, err := bound.host.ConsumeImportWrite(world.ctx, ProgramImportWrite{Name: "push"}, ProgramSha256{7}); !errors.Is(err, ErrProgramImportHeld) {
		t.Fatal("a write passed with its owner away", err)
	}
	if err := check(world.ctx); err == nil {
		t.Fatal("a turn started with its owner away")
	}
	awaitTestState(t, "the scope's release", func() bool { return member.ProgramImportWrites().host == nil })
}

// The reserved scope refuses until the room is known, is none for an ordinary room, and only the newest link holds it.
func TestProgramImportWritesHolder(t *testing.T) {
	settings := &ProgramSettings{}
	holder, err := settings.ReserveProgramImport(RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := settings.ReserveProgramImport(RealClock{}); !errors.Is(err, ErrProgramImportUnavailable) {
		t.Fatal("reserved twice", err)
	}
	member := &Sidecar{settings: &SidecarSettings{Program: settings}}
	if scope := member.ProgramImportWrites(); scope == nil || scope.host != nil {
		t.Fatal("an unknown room does not refuse")
	}
	first, second := &importRoomTestHost{}, &importRoomTestHost{}
	holder.bind("sketch", NewId(), NewId(), NewId(), NewId(), first, nil)
	holder.bind("sketch", NewId(), NewId(), NewId(), NewId(), second, nil)
	holder.unbind(first)
	if scope := member.ProgramImportWrites(); scope == nil || scope.host != ProgramImportWriteHost(second) {
		t.Fatal("an old link took the new one's scope")
	}
	holder.Release()
	if member.ProgramImportWrites() == nil {
		t.Fatal("an import's room was made an ordinary one")
	}
	holder.unbind(second)
	if scope := member.ProgramImportWrites(); scope == nil || scope.host != nil {
		t.Fatal("a room whose link ended does not refuse")
	}
	holder.Release()
	if member.ProgramImportWrites() != nil {
		t.Fatal("an ordinary room is held to an import's scope")
	}
}

// A source that launches enclaves and says which image an import's starts from.
type importRoomsTestSource struct {
	EnclaveProvisionSource
	image *ProgramImportRoomsImage
}

// The image the test set.
func (self *importRoomsTestSource) ImportRoomsImage() *ProgramImportRoomsImage { return self.image }

// Refused: nothing here is launched.
func (self *importRoomsTestSource) InspectEnclave(context.Context, Id, uint64) (*EnclaveInspection, error) {
	return nil, ErrEnclaveNoProvider
}

// A device hosts imports only where the source of its enclaves says which image one would start from, and the source's
// other abilities stay to be found behind the rooms.
func TestProgramImportRoomsAround(t *testing.T) {
	device := &Sidecar{}
	plain := &struct{ EnclaveProvisionSource }{}
	if source, err := programImportRoomsAround(device, plain); err != nil || source != EnclaveProvisionSource(plain) {
		t.Fatal("a source with no image hosts imports", err)
	}
	launching := &importRoomsTestSource{}
	source, err := programImportRoomsAround(device, launching)
	if err != nil {
		t.Fatal(err)
	}
	rooms, ok := source.(programImportProvisionSource)
	if !ok || rooms.importImage() != nil {
		t.Fatal("an unknown image is offered")
	}
	launching.image = &ProgramImportRoomsImage{Root: ProgramSha256{1}}
	if rooms.importImage() != nil {
		t.Fatal("an image whose skills nobody says is offered")
	}
	launching.image.Skills = []string{"draw"}
	if image := rooms.importImage(); image == nil || image.root != (ProgramSha256{1}) || !slices.Equal(image.skills, []string{"draw"}) {
		t.Fatal(image)
	}
	if again, err := programImportRoomsAround(device, source); err != nil || again != source {
		t.Fatal("the rooms were put around themselves", err)
	}
	if inspector, ok := enclaveProvisionSourceAs[EnclaveInspector](source); !ok || inspector != EnclaveInspector(launching) {
		t.Fatal("the launching source's own abilities are hidden")
	}
	if _, ok := enclaveProvisionSourceAs[EnclaveStartAuthority](source); ok {
		t.Fatal("an ability no source has was found")
	}
}

// An import's enclave is known by its reviewed name and its role, and by nothing else.
func TestProgramImportEnclaveSettings(t *testing.T) {
	id := NewId()
	if !ProgramImportEnclaveSettings(&EnclaveSettingsFile{EnclaveId: id, Role: "agents", Name: programImportEnclaveName(id)}) {
		t.Fatal("an import's enclave is not known")
	}
	for _, file := range []*EnclaveSettingsFile{
		nil, {}, {EnclaveId: id, Role: "agents", Name: "pack"}, {EnclaveId: id, Role: "agents", Name: programImportEnclaveName(NewId())},
		{EnclaveId: id, Role: "indexer", Name: programImportEnclaveName(id)},
	} {
		if ProgramImportEnclaveSettings(file) {
			t.Fatal("taken for an import's", file)
		}
	}
}
