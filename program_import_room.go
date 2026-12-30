//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An import's room: the enclave's half of §43.7 to §43.11, in the enclave's daemon and outside its container. The
// person's own device calls it over program_import_room_wire.go; nothing in the container and no other device can.
//
//	fetch      the daemon reads the pinned archive, and what a site's index names, through the enclave's own exits
//	setup      a setup container (EnclaveContainerRoleSetup) with the approved pack, no socket and no interface: its
//	           names and connections go through program_import_room_network.go alone. It stops when its step ends
//	install    the agents' container starts over the same files, with the socket; the pack is placed, `ur install
//	           <harness> --gateway` runs as the harness's user, and the trust is written
//	snapshot   the changed files are packed and go to the owner, who alone can write them in the vault; then the
//	           harness's agent starts
//	restore    on a later start: the archive is read from the person's vault, its SHA-256 checked before a byte of it is
//	           unpacked, the agents' container started over it, its seal checked, and the agent started
//
// A room does one of these at a time, each once in the incarnation's life: a second setup needs a new incarnation. No
// step takes another's place: a room that has begun a setup never restores, and one that restored never sets up.
package sidecar

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// Where an import's harness works, in its container.
const programImportWorkspace = "/work"

// The name of the enclave of the import whose enclave id is id. The id is drawn as the import is reviewed, so no
// person's enclave has such a name of its own, and the guest reads from its settings that it is an import's.
func programImportEnclaveName(id Id) string { return "pack-" + id.String() }

// Whether a verified settings file is an import's enclave.
func ProgramImportEnclaveSettings(file *EnclaveSettingsFile) bool {
	return file != nil && file.EnclaveId != (Id{}) && file.Role == "agents" && file.Name == programImportEnclaveName(file.EnclaveId)
}

// The public reads of a room: the enclave's own exits, never the container's.
type ProgramImportRoomExits interface {
	PublicAddresses(ctx context.Context, host string) ([]netip.Addr, error)
	PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error)
	PublicResource(ctx context.Context, address string, limit int64) ([]byte, error)
	// The addresses no egress may reach, as they are held now.
	AddressCheck(ctx context.Context) (*EgressAddressCheck, error)
	// Dials host at one of addresses, checked again, on TCP 443.
	DialPublic(ctx context.Context, host string, addresses []netip.Addr) (net.Conn, error)
}

// A container as a room uses it: an *EnclaveContainer.
type ProgramImportRoomContainer interface {
	HarnessContainer
	Plan() *EnclaveContainerPlan
	RootHandle() (*os.File, error)
	ListenInNamespace(network string, address string) (net.Listener, error)
	ListenPacketInNamespace(network string, address string) (net.PacketConn, error)
	Stop(ctx context.Context) error
}

var _ ProgramImportRoomContainer = (*EnclaveContainer)(nil)

// The bounds of a room.
type ProgramImportRoomSettings struct {
	Wire  *ProgramImportWireSettings
	Gate  *ProgramImportGateSettings
	Layer *ProgramImportLayerSettings
	User  ProgramImportUserSettings
	// The bounds of the harness's own package.
	Package *ProgramImportPackageSettings
	// The most a reviewed pack and one public read hold.
	PackMaxByteCount int64
	ReadMaxByteCount int64
	// The most read of a file the room changes: the container's list of its users or groups, a trust file or a harness's
	// configuration, and a harness's own state, which grows with its use. A larger one fails the step.
	UserFileMaxByteCount  int64
	TrustFileMaxByteCount int64
	StateFileMaxByteCount int64
	// How long ago a file must have changed for its digest to be kept. It is past the step of any file system's clock, in
	// which a second change would leave the file's time as it was.
	DigestKeepAge time.Duration
	// Calls served at once, reads among them. A call past them waits its turn, or is refused where the room is busy with
	// a step.
	CallMaxCount int
	// What each start of the agents' container, and each command of an install, may take.
	StopTimeout time.Duration
	// Folders of the changed files whose content a snapshot leaves out: what a start makes anew.
	Transient []string
	// The most links followed from one name to what it leads to, as the enclave's own kernel follows them.
	LinkMaxCount int
}

// The defaults.
func DefaultProgramImportRoomSettings() *ProgramImportRoomSettings {
	return &ProgramImportRoomSettings{
		Wire: DefaultProgramImportWireSettings(), Gate: DefaultProgramImportGateSettings(), Layer: DefaultProgramImportLayerSettings(),
		Package: DefaultProgramImportPackageSettings(),
		User:    ProgramImportUserSettings{Name: "agent", Uid: 1000, Gid: 1000}, PackMaxByteCount: 256 * 1024 * 1024, ReadMaxByteCount: 64 * 1024 * 1024,
		UserFileMaxByteCount: 1024 * 1024, TrustFileMaxByteCount: 8 * 1024 * 1024, StateFileMaxByteCount: 64 * 1024 * 1024, DigestKeepAge: time.Minute,
		CallMaxCount: 16, StopTimeout: 30 * time.Second, Transient: []string{"run", "tmp", "var/tmp", "var/log"},
		LinkMaxCount: 40,
	}
}

// What a room runs on.
type ProgramImportRoomArgs struct {
	Settings *ProgramImportRoomSettings
	// The import's enclave and this incarnation of it.
	EnclaveId   Id
	Incarnation uint64
	// Whether deviceId is a device of the person whose import this is, by the config as verified now. It may wait, until
	// ctx ends, for the policy of a head still being installed.
	Authorize func(ctx context.Context, deviceId Id) bool
	Exits     ProgramImportRoomExits
	// Where the container's changed files are on the enclave's disk (EnclaveContainerPlan.UpperPath), and a folder of the
	// same disk for an archive as it is made or read.
	LayerPath   string
	ScratchPath string
	// The one nameserver of a setup container (EnclaveContainerSettings.SetupResolverAddress).
	ResolverAddress netip.Addr
	// Start the setup container, and the agents' container with its socket and Harness. Agents runs once, and what it
	// answers ends with ctx.
	StartSetup  func(ctx context.Context) (ProgramImportRoomContainer, error)
	StartAgents func(ctx context.Context) (ProgramImportRoomContainer, *EnclaveDaemonService, error)
	// Runs the import's harness; nil where this release cannot, and then no import is installed or restored.
	Driver ProgramImportDriver
	// Reads path of the person's vault.
	ReadVault func(ctx context.Context, vaultId Id, path string, out io.Writer) error
	// The scope every call through the container's socket is held to, which this room binds and unbinds.
	Writes *ProgramImportWritesHolder
	// The egress in force at the enclave's daemon, empty where it cannot be read.
	Egress func() EnclaveEgressMode
	// Has every model call of this enclave spend agentId's budget, whichever of its agents makes it. A second agent is
	// refused.
	Billing func(agentId Id) error
	// Makes the gateway grant of the import's harness again, which its setup made in another incarnation's daemon and no
	// snapshot holds.
	Grant func(ctx context.Context, harness string) error
	// What this enclave's own ledger still holds of paid calls, by call. Nil answers unknown.
	Holds func() map[Id]uint64
	Clock Clock
	Log   Logger
	// Whose certificates the harness's publisher may have, nil for the system's own. A test's publisher has its own.
	packageRoots *x509.CertPool
	// Told each refusal whole, for a test; nil in a release, whose log names its code alone, since an error may name the
	// person's or the pack's own files.
	Refused func(op string, err error)
}

// An import's room. Safe for concurrent use.
type ProgramImportRoom struct {
	args     ProgramImportRoomArgs
	settings ProgramImportRoomSettings
	ctx      context.Context
	cancel   context.CancelFunc
	calls    chan struct{}
	running  sync.WaitGroup
	// Taken by the one step that runs.
	turn chan struct{}

	stateLock sync.Mutex
	closed    bool
	phase     string
	files     *programImportRoomFiles
	container ProgramImportRoomContainer
	service   *EnclaveDaemonService
	driven    ProgramImportDriven
	start     *programImportRoomStart
	snapshot  ProgramSha256
	seal      ProgramSha256
	restored  bool
	host      *programImportRoomHost
	// The harness's package between its fetch, before the setup, and the install that lays it down.
	packaged    *programImportPackage
	packageBody *programImportRoomBody
	// The last observation's content and the revision it was given.
	observed string
	revision Id
	// Whether a turn or a person was there since the last look that found neither, and the first of those looks.
	busy     bool
	idleTime time.Time
}

// The steps a room has passed, in order. A failed one leaves the room failed until its enclave starts again.
const (
	programImportRoomNew       = ""
	programImportRoomSetup     = "setup"
	programImportRoomInstalled = "install"
	programImportRoomReady     = "ready"
	programImportRoomFailed    = "failed"
)

// A room that serves no call yet.
func NewProgramImportRoom(ctx context.Context, args *ProgramImportRoomArgs) (*ProgramImportRoom, error) {
	if args == nil || args.Settings == nil || args.EnclaveId == (Id{}) || args.Incarnation == 0 || args.Authorize == nil || args.Exits == nil ||
		args.StartSetup == nil || args.StartAgents == nil || args.ReadVault == nil || args.Writes == nil || args.Egress == nil || args.Holds == nil || args.Billing == nil || args.Grant == nil || args.Clock == nil ||
		args.LayerPath == "" || args.ScratchPath == "" {
		return nil, ErrProgramImportUnavailable
	}
	roomCtx, cancel := context.WithCancel(ctx)
	return &ProgramImportRoom{
		args: *args, settings: *args.Settings, ctx: roomCtx, cancel: cancel, calls: make(chan struct{}, args.Settings.CallMaxCount),
		turn: make(chan struct{}, 1), revision: NewId(),
	}, nil
}

// Closes when the room ended, by Close or because its agents' container or Harness did.
func (self *ProgramImportRoom) Done() <-chan struct{} { return self.ctx.Done() }

// Ends every call, the agent, its container and the write scope, in that order, and waits for them.
func (self *ProgramImportRoom) Close() {
	self.cancel()
	driven, service, files := func() (ProgramImportDriven, *EnclaveDaemonService, *programImportRoomFiles) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, nil, nil
		}
		self.closed = true
		return self.driven, self.service, self.files
	}()
	self.args.Writes.unbind(nil)
	if driven != nil {
		driven.Close()
	}
	if service != nil && service.Close != nil {
		service.Close()
	}
	self.running.Wait()
	self.dropPackage()
	if files != nil {
		files.close()
	}
}

// Answers a stream of the owner's. See StreamAcceptFunction.
func (self *ProgramImportRoom) Accept(ctx context.Context, incoming *StreamIncoming) error {
	if incoming == nil || incoming.Edge || incoming.Target != programImportRoomTarget || len(incoming.Ticket) != 0 || len(incoming.Metadata) != 0 ||
		incoming.Peer == nil || incoming.Peer.Restricted || incoming.Peer.SidecarId == (Id{}) || self.ctx.Err() != nil || !self.args.Authorize(ctx, incoming.Peer.SidecarId) {
		return ErrProgramImportUnavailable
	}
	deviceId := incoming.Peer.SidecarId
	return self.Serve(incoming.Stream, func(ctx context.Context) bool { return self.args.Authorize(ctx, deviceId) })
}

// Serves one call over conn, which it then owns, for a caller that authorized still accepts at each step.
func (self *ProgramImportRoom) Serve(conn net.Conn, authorized func(ctx context.Context) bool) error {
	select {
	case self.calls <- struct{}{}:
	default:
		return ErrProgramImportUnavailable
	}
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.running.Go(func() {
			defer func() { <-self.calls }()
			self.serve(conn, authorized)
		})
		return true
	}()
	if !started {
		<-self.calls
		return ErrProgramImportUnavailable
	}
	return nil
}

// Answers one call on conn, and closes it. authorized is asked before the call and again before its answer goes out.
func (self *ProgramImportRoom) serve(conn net.Conn, authorized func(ctx context.Context) bool) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(self.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	link := newProgramImportRoomLink(conn, self.settings.Wire)
	kind, payload, err := link.receive()
	call := &programImportRoomCall{}
	if err != nil || kind != programImportFrameCall || programImportRoomDecode(payload, call) != nil {
		return
	}
	fail := func(err error) {
		if self.args.Refused != nil {
			self.args.Refused(call.Op, err)
		}
		if self.args.Log != nil && ctx.Err() == nil {
			self.args.Log.Infof("[import] %s refused: %s", call.Op, programImportRoomCode(err, true))
		}
		failure := &programImportRoomFailure{Code: programImportRoomCode(err, false)}
		if refusal := (*programImportRoomRefusal)(nil); errors.As(err, &refusal) {
			failure.Usage = refusal.usage
		}
		link.sendJson(programImportFrameFailure, failure)
	}
	if call.EnclaveId != self.args.EnclaveId || call.Incarnation != self.args.Incarnation || !authorized(ctx) {
		fail(ErrProgramImportChanged)
		link.drain()
		return
	}
	stopAlive := link.alive()
	defer stopAlive()
	if call.Op == programImportOpRuntime {
		if err := self.serveRuntime(ctx, link, call.Args, authorized); err != nil {
			fail(err)
		}
		return
	}
	body, err := self.body(link)
	if err != nil {
		fail(err)
		link.drain()
		return
	}
	defer body.close()
	// From here the owner says only that it is there. Its end ends the operation.
	go func() {
		defer cancel()
		link.receive()
	}()
	reply := &programImportRoomReply{}
	defer func() {
		if reply.close != nil {
			reply.close()
		}
	}()
	result, err := self.operate(ctx, call, body.file, reply)
	body.close()
	if err == nil && !authorized(ctx) {
		err = ErrProgramImportChanged
	}
	if err != nil {
		fail(err)
		return
	}
	if link.sendBody(reply.body) != nil {
		return
	}
	// nothing of the call stays on the disk once the owner has the answer
	if reply.close != nil {
		reply.close()
		reply.close = nil
	}
	link.sendJson(programImportFrameAnswer, result)
}

// The bytes an operation answers with beside its result.
type programImportRoomReply struct {
	body  io.Reader
	close func()
}

// A call's bytes, on the enclave's own disk.
type programImportRoomBody struct {
	file *os.File
}

// Closes the file and removes it, once.
func (self *programImportRoomBody) close() {
	if self.file == nil {
		return
	}
	name := self.file.Name()
	self.file.Close()
	os.Remove(name)
	self.file = nil
}

// Reads a call's body whole before the operation starts.
func (self *ProgramImportRoom) body(link *programImportRoomLink) (*programImportRoomBody, error) {
	file, err := self.scratch()
	if err != nil {
		return nil, err
	}
	body := &programImportRoomBody{file: file}
	n, err := io.Copy(file, io.LimitReader(link, self.settings.PackMaxByteCount+1))
	if err == nil && self.settings.PackMaxByteCount < n {
		err = ErrProgramImportTree
	}
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	if err != nil {
		body.close()
		return nil, err
	}
	return body, nil
}

// A new file of the room's own scratch folder.
func (self *ProgramImportRoom) scratch() (*os.File, error) {
	if err := os.MkdirAll(self.args.ScratchPath, 0o700); err != nil {
		return nil, err
	}
	return os.CreateTemp(self.args.ScratchPath, "import-")
}

// Runs one operation.
func (self *ProgramImportRoom) operate(ctx context.Context, call *programImportRoomCall, body io.Reader, reply *programImportRoomReply) (any, error) {
	switch call.Op {
	case programImportOpAddresses, programImportOpArchive, programImportOpResource:
		return self.read(ctx, call, reply)
	case programImportOpObserve:
		return self.observe(ctx)
	case programImportOpConfiguration:
		return self.configurationReply(ctx, reply)
	}
	select {
	case self.turn <- struct{}{}:
	default:
		// one step at a time, and no step waits behind another
		return nil, ErrProgramImportChanged
	}
	defer func() { <-self.turn }()
	switch call.Op {
	case programImportOpSetup:
		return self.setup(ctx, call.Args, body)
	case programImportOpInstall:
		return self.install(ctx, call.Args)
	case programImportOpSnapshot:
		return self.pack(ctx, call.Args, reply)
	case programImportOpRestore:
		return self.restore(ctx, call.Args)
	}
	return nil, ErrProgramImportUnavailable
}

// What to read: a host's addresses, a commit's archive or an address' content, up to Limit.
type programImportReadArgs struct {
	Host       string `json:"host,omitempty"`
	Repository string `json:"repository,omitempty"`
	Commit     string `json:"commit,omitempty"`
	Address    string `json:"address,omitempty"`
	Limit      int64  `json:"limit,omitempty"`
}

// What a read answers beside its bytes.
type programImportReadResult struct {
	Addresses []netip.Addr `json:"addresses,omitempty"`
	Root      string       `json:"root,omitempty"`
	Host      string       `json:"host,omitempty"`
}

// The fetch phase's reads, which need no container and change nothing.
func (self *ProgramImportRoom) read(ctx context.Context, call *programImportRoomCall, reply *programImportRoomReply) (any, error) {
	args, result := &programImportReadArgs{}, &programImportReadResult{}
	if err := programImportRoomDecode(call.Args, args); err != nil {
		return nil, err
	}
	if call.Op == programImportOpAddresses {
		addresses, err := self.args.Exits.PublicAddresses(ctx, args.Host)
		result.Addresses = addresses
		return result, err
	}
	if args.Limit <= 0 || self.settings.ReadMaxByteCount < args.Limit {
		return nil, ErrProgramImportTree
	}
	var data []byte
	var err error
	if call.Op == programImportOpArchive {
		data, result.Root, result.Host, err = self.args.Exits.PublicArchive(ctx, args.Repository, args.Commit, args.Limit)
	} else {
		data, err = self.args.Exits.PublicResource(ctx, args.Address, args.Limit)
	}
	reply.body = bytes.NewReader(data)
	return result, err
}

// A setup to run: its script, the hosts it may reach, its environment and the tools to install; and the package of the
// harness that the review named, which the room itself fetches.
type programImportSetupArgs struct {
	Package     *programImportPackage `json:"package"`
	Script      string                `json:"script,omitempty"`
	Hosts       []string              `json:"hosts,omitempty"`
	Environment map[string]string     `json:"environment,omitempty"`
	Tools       []ProgramFeaturedTool `json:"tools,omitempty"`
}

// What the setup reached, and the tools it left installed.
type programImportSetupResult struct {
	Usage     []ProgramImportUsage `json:"usage,omitempty"`
	Installed []ProgramSha256      `json:"installed,omitempty"`
}

// Moves the room from one phase to the next, or refuses a step out of its order.
func (self *ProgramImportRoom) enter(from, to string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.phase != from {
		return ErrProgramImportChanged
	}
	self.phase = to
	return nil
}

// Leaves the room in its failed phase, where it takes no further step of a setup.
func (self *ProgramImportRoom) failed() {
	self.dropPackage()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.phase = programImportRoomFailed
}

// The second phase: the harness's package on the daemon's own disk, then the pack in its place and, where the person
// turned one on, its setup, both in a container that reaches nothing but the approved hosts.
func (self *ProgramImportRoom) setup(ctx context.Context, raw json.RawMessage, body io.Reader) (result any, err error) {
	args := &programImportSetupArgs{}
	if err := programImportRoomDecode(raw, args); err != nil {
		return nil, err
	}
	if self.args.Driver == nil {
		return nil, ErrProgramImportNoDriver
	}
	if args.Script != "" && (!strings.HasPrefix(args.Script, "./") || path.Join("/", args.Script)[1:] != args.Script[2:] || len(args.Tools) != 0) {
		return nil, ErrProgramImportTree
	}
	if !args.Package.valid(self.settings.Package.MaxByteCount) {
		return nil, ErrProgramImportTree
	}
	if err := self.enter(programImportRoomNew, programImportRoomSetup); err != nil {
		return nil, err
	}
	check, err := self.prepare(ctx, args.Package)
	if err != nil {
		self.failed()
		return nil, err
	}
	network := &ProgramImportNetwork{
		resolver: self.args.Exits, check: check, allowed: slices.Clone(args.Hosts), lookups: map[string]*importLookup{},
		usageMaxCount: DefaultProgramImportSettings().UsageMaxCount,
	}
	defer func() {
		usage := network.close()
		if err != nil {
			self.failed()
			err = &programImportRoomRefusal{err: err, usage: usage}
			return
		}
		result.(*programImportSetupResult).Usage = usage
	}()
	container, err := self.args.StartSetup(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.settings.StopTimeout)
		defer cancel()
		// the agents' container may start only once nothing of setup's runs
		if stopErr := container.Stop(stopCtx); stopErr != nil && err == nil {
			err = fmt.Errorf("%w: %w", ErrProgramImportSetupFailed, stopErr)
		}
	}()
	files, err := openProgramImportRoomFiles(container, &self.settings)
	if err != nil {
		return nil, err
	}
	defer files.close()
	workspace := strings.TrimPrefix(programImportWorkspace, "/")
	if err := errors.Join(files.makeUser(), files.folder(workspace, true)); err != nil {
		return nil, err
	}
	pack := path.Join(workspace, programImportPackFolder)
	if err := files.writePack(ctx, pack, body, self.settings.PackMaxByteCount); err != nil {
		return nil, err
	}
	done := &programImportSetupResult{}
	if args.Script == "" && len(args.Tools) == 0 {
		return done, ctx.Err()
	}
	gate, err := openProgramImportGate(ctx, &programImportGateArgs{
		Settings: self.settings.Gate, ResolverAddress: self.args.ResolverAddress, Network: network,
		Listen: container.ListenInNamespace, Packet: container.ListenPacketInNamespace, Dial: self.args.Exits.DialPublic,
	})
	if err != nil {
		return nil, err
	}
	defer gate.Close()
	step := &programImportRoomStep{container: container, user: "root", folder: "/" + pack, environment: self.environment(args.Environment)}
	if args.Script != "" {
		err = step.run(ctx, args.Script)
	} else {
		done.Installed, err = step.installTools(ctx, files, args.Tools)
	}
	if err != nil {
		return nil, programImportStepError(ctx, ErrProgramImportSetupFailed, err)
	}
	return done, ctx.Err()
}

// What a setup needs before anything of the pack runs: a disk nothing ran on, the addresses no egress may reach, and the
// harness's package, whole and checked.
func (self *ProgramImportRoom) prepare(ctx context.Context, row *programImportPackage) (*EgressAddressCheck, error) {
	if err := self.fresh(); err != nil {
		return nil, err
	}
	check, err := self.args.Exits.AddressCheck(ctx)
	if err == nil && check == nil {
		err = ErrProgramImportUnavailable
	}
	if err != nil {
		return nil, err
	}
	body, err := self.fetchPackage(ctx, row, check)
	if err != nil {
		return nil, err
	}
	return check, self.keepPackage(row, body)
}

// A step's failure: ctx's own end where that is why, else what the step was, without the program's words.
func programImportStepError(ctx context.Context, step, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, step) {
		return err
	}
	return fmt.Errorf("%w: %w", step, err)
}

// What a program of the import's sees of its environment: its home and the approved values.
func (self *ProgramImportRoom) environment(approved map[string]string) []string {
	environment := []string{"HOME=/" + programImportHomeFolder, "LANG=C.UTF-8"}
	for name, value := range approved {
		environment = append(environment, name+"="+value)
	}
	slices.Sort(environment)
	return environment
}

// Runs an import's programs in one container, as one user.
type programImportRoomStep struct {
	container   HarnessContainer
	user        string
	folder      string
	environment []string
}

// Runs one program to its end. Ending ctx kills it and everything it started. What it prints is the pack's own and goes
// nowhere.
func (self *programImportRoomStep) run(ctx context.Context, argv ...string) error {
	return self.runIn(ctx, self.folder, argv...)
}

// Runs argv in folder and discards its output, killed as ctx ends.
func (self *programImportRoomStep) runIn(ctx context.Context, folder string, argv ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	process, err := self.container.Exec(ctx, &EnclaveContainerExec{
		User: self.user, Argv: argv, Env: self.environment, Dir: folder, Stdin: bytes.NewReader(nil), Stdout: io.Discard, Stderr: io.Discard,
	})
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { process.Kill() })
	defer stop()
	code, err := process.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && code != 0 {
		err = fmt.Errorf("%s ended with %d", path.Base(argv[0]), code)
	}
	return err
}

// A featured skill's tools (§43.15): each is fetched at its pinned version, its bytes checked against the release's
// digest, and only then installed, with no script of its own running.
func (self *programImportRoomStep) installTools(ctx context.Context, files *programImportRoomFiles, tools []ProgramFeaturedTool) ([]ProgramSha256, error) {
	installed := []ProgramSha256{}
	for i, tool := range tools {
		folder := path.Join(programImportStateFolder, "tools", fmt.Sprint(i))
		if err := files.folder(folder, false); err != nil {
			return nil, err
		}
		fetch := map[string][]string{
			"npm":   {"npm", "pack", "--ignore-scripts", "--registry=https://" + tool.Host + "/", tool.Name + "@" + tool.Version},
			"wheel": {"pip3", "download", "--no-deps", "--only-binary=:all:", "--no-cache-dir", tool.Name + "==" + tool.Version},
			"image": {"apt-get", "download", tool.Name + "=" + tool.Version},
		}[tool.Channel]
		if fetch == nil {
			return nil, ErrProgramImportTree
		}
		if err := self.runIn(ctx, "/"+folder, fetch...); err != nil {
			return nil, err
		}
		name, digest, err := files.only(folder)
		if err != nil {
			return nil, err
		}
		if digest.String() != tool.Sha256 {
			return nil, errFeaturedInvalid
		}
		target := "/" + path.Join(folder, name)
		install := map[string][]string{
			"npm":   {"npm", "install", "--global", "--ignore-scripts", "--no-audit", "--no-fund", target},
			"wheel": {"pip3", "install", "--no-deps", "--no-index", "--break-system-packages", target},
			"image": {"dpkg", "--install", target},
		}[tool.Channel]
		if err := self.run(ctx, install...); err != nil {
			return nil, err
		}
		installed = append(installed, digest)
	}
	return installed, files.root.RemoveAll(path.Join(programImportStateFolder, "tools"))
}

// What to place: the harness' start, the items on and off, the trust the person gave and the egress.
type programImportInstallArgs struct {
	Start  *programImportRoomStart `json:"start"`
	Items  []ProgramImportItem     `json:"items,omitempty"`
	Off    []ProgramImportItem     `json:"off,omitempty"`
	Trust  map[string]string       `json:"trust,omitempty"`
	Egress string                  `json:"egress,omitempty"`
}

// The third phase, in the agents' container.
func (self *ProgramImportRoom) install(ctx context.Context, raw json.RawMessage) (_ any, err error) {
	args := &programImportInstallArgs{}
	if err := programImportRoomDecode(raw, args); err != nil {
		return nil, err
	}
	if !args.Start.valid() {
		return nil, ErrProgramImportTree
	}
	if err := self.enter(programImportRoomSetup, programImportRoomInstalled); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			self.failed()
		}
	}()
	row, body, err := self.takePackage(args.Start.Harness)
	if err != nil {
		return nil, err
	}
	defer body.close()
	container, files, err := self.agents(ctx)
	if err != nil {
		return nil, err
	}
	if err := files.placePackage(ctx, row, body); err != nil {
		return nil, programImportStepError(ctx, ErrProgramImportInstallFailed, err)
	}
	step := &programImportRoomStep{container: container, user: self.settings.User.exec(), folder: args.Start.Workspace, environment: self.environment(args.Start.Environment)}
	if err := self.placeInstall(ctx, files, step, args); err != nil {
		return nil, programImportStepError(ctx, ErrProgramImportInstallFailed, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.start = args.Start
	return struct{}{}, ctx.Err()
}

// Gives the harness its home, remakes the administrator's folders and places the reviewed items in them.
func (self *ProgramImportRoom) placeInstall(ctx context.Context, files *programImportRoomFiles, step *programImportRoomStep, args *programImportInstallArgs) error {
	// What setup wrote in the harness's home is the harness's from now on. The pack stays root's.
	root := &programImportRoomStep{container: step.container, user: "root", folder: "/", environment: step.environment}
	if err := root.run(ctx, "chown", "-Rh", step.user, "/"+programImportHomeFolder); err != nil {
		return err
	}
	// The administrator's own folders are remade: what a setup left in one, or a link in its place, would be rules nobody
	// reviewed, or the harness user's to change.
	for _, folder := range []string{programImportManagedFolder, programImportStateFolder} {
		if err := files.remake(folder); err != nil {
			return err
		}
	}
	for name, text := range args.Trust {
		if err := files.write(path.Join(programImportStateFolder, "trust", name), []byte(text), 0o600, false); err != nil {
			return err
		}
		target, mode, harness := path.Join(programImportHomeFolder, name), os.FileMode(0o600), true
		if name == programImportManagedFile {
			// the administrator's file, which the harness's user reads and cannot change
			target, mode, harness = path.Join(programImportManagedFolder, name), 0o644, false
		}
		if err := self.mergeTrust(files, target, []byte(text), mode, harness); err != nil {
			return err
		}
	}
	placing := &programImportPlacing{
		files: files, harness: args.Start.Harness, run: step.run, pack: path.Join(strings.TrimPrefix(args.Start.Workspace, "/"), programImportPackFolder),
		request: &ProgramImportInstall{Workspace: args.Start.Workspace, Items: args.Items, Off: args.Off},
	}
	if err := placing.place(ctx); err != nil {
		return err
	}
	if err := step.run(ctx, importInstallCommand(args.Start.Harness)...); err != nil {
		return err
	}
	return placing.placeHooks()
}

// Writes a trust file, over what setup may have written of its name: a setup's own settings of the harness's stay beside
// the approved ones, and the approved ones win.
func (self *ProgramImportRoom) mergeTrust(files *programImportRoomFiles, target string, text []byte, mode os.FileMode, harness bool) error {
	held, err := files.read(target, files.settings.StateFileMaxByteCount)
	if err != nil {
		return err
	}
	if path.Base(target) == programImportClaudeState && held != nil {
		own, approved := map[string]json.RawMessage{}, map[string]json.RawMessage{}
		if json.Unmarshal(held, &own) != nil || json.Unmarshal(text, &approved) != nil {
			return ErrProgramImportTree
		}
		for name, value := range approved {
			own[name] = value
		}
		if text, err = json.Marshal(own); err != nil {
			return err
		}
	} else if path.Ext(target) == ".toml" && held != nil {
		// both would name one table, which Codex refuses to read
		return fmt.Errorf("%w: the setup wrote the harness's configuration", ErrProgramImportInstallFailed)
	}
	return files.write(target, text, mode, harness)
}

// Starts the agents' container and its Harness, once in the room's life. The room ends with them.
func (self *ProgramImportRoom) agents(ctx context.Context) (ProgramImportRoomContainer, *programImportRoomFiles, error) {
	if self.args.Driver == nil {
		return nil, nil, ErrProgramImportNoDriver
	}
	// They outlive the call that starts them, so they end with the room.
	container, service, err := self.args.StartAgents(self.ctx)
	if err != nil {
		return nil, nil, err
	}
	files, err := openProgramImportRoomFiles(container, &self.settings)
	if err != nil {
		service.Close()
		return nil, nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.container != nil {
		files.close()
		service.Close()
		return nil, nil, ErrProgramImportChanged
	}
	self.container, self.service, self.files = container, service, files
	self.running.Go(func() {
		select {
		case <-service.Done:
			self.cancel()
		case <-self.ctx.Done():
		}
	})
	return container, files, ctx.Err()
}

// The sealed files as they are now.
func (self *ProgramImportRoom) configuration(ctx context.Context) (map[string][]byte, error) {
	files := func() *programImportRoomFiles {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.phase != programImportRoomInstalled && self.phase != programImportRoomReady {
			return nil
		}
		return self.files
	}()
	if files == nil {
		return nil, ErrProgramImportUnavailable
	}
	return files.configuration(ctx, programImportWorkspace)
}

// The placed configuration, as an archive.
func (self *ProgramImportRoom) configurationReply(ctx context.Context, reply *programImportRoomReply) (any, error) {
	config, err := self.configuration(ctx)
	if err != nil {
		return nil, err
	}
	archive := &bytes.Buffer{}
	if err := programImportPackArchive(config, nil, archive); err != nil {
		return nil, err
	}
	reply.body = archive
	return struct{}{}, nil
}

// Whether the sealed files are those seal was made of.
func (self *ProgramImportRoom) sealed(ctx context.Context, seal ProgramSha256) error {
	config, err := self.configuration(ctx)
	if err != nil {
		return err
	}
	if current, err := importConfigurationSeal(config); err != nil || current != seal || seal == (ProgramSha256{}) {
		return ErrProgramImportChanged
	}
	return nil
}

// The seal the snapshot is taken under.
type programImportSnapshotArgs struct {
	Seal ProgramSha256 `json:"seal"`
}

// A snapshot's digest and size.
type programImportSnapshotResult struct {
	Snapshot  ProgramSha256 `json:"snapshot"`
	ByteCount int64         `json:"byte_count"`
}

// The fourth phase: packs the changed files, sends them to the owner, and starts the agent.
func (self *ProgramImportRoom) pack(ctx context.Context, raw json.RawMessage, reply *programImportRoomReply) (_ any, err error) {
	args := &programImportSnapshotArgs{}
	if err := programImportRoomDecode(raw, args); err != nil {
		return nil, err
	}
	if err := self.sealed(ctx, args.Seal); err != nil {
		return nil, err
	}
	if err := self.enter(programImportRoomInstalled, programImportRoomReady); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			self.failed()
		}
	}()
	layer, err := os.OpenRoot(self.args.LayerPath)
	if err != nil {
		return nil, err
	}
	defer layer.Close()
	file, err := self.scratch()
	if err != nil {
		return nil, err
	}
	reply.close = func() { (&programImportRoomBody{file: file}).close() }
	result := &programImportSnapshotResult{}
	if result.Snapshot, result.ByteCount, err = packProgramImportLayer(ctx, layer, self.settings.Transient, self.settings.Layer, file); err != nil {
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	reply.body = file
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.snapshot, self.seal, self.restored = result.Snapshot, args.Seal, true
	}()
	return result, self.drive(ctx)
}

// Where the snapshot is kept, the digest and seal it must have, and the harness' start.
type programImportRestoreArgs struct {
	VaultId  Id                      `json:"vault_id"`
	Path     string                  `json:"path"`
	Snapshot ProgramSha256           `json:"snapshot"`
	Seal     ProgramSha256           `json:"seal"`
	Start    *programImportRoomStart `json:"start"`
}

// A later start: exactly what the person's Get set up, or nothing.
func (self *ProgramImportRoom) restore(ctx context.Context, raw json.RawMessage) (_ any, err error) {
	args := &programImportRestoreArgs{}
	if err := programImportRoomDecode(raw, args); err != nil {
		return nil, err
	}
	if !args.Start.valid() || args.VaultId == (Id{}) || args.Snapshot == (ProgramSha256{}) || args.Seal == (ProgramSha256{}) ||
		args.Path != programImportSnapshotPath(self.args.EnclaveId) {
		return nil, ErrProgramImportChanged
	}
	if self.args.Driver == nil {
		return nil, ErrProgramImportNoDriver
	}
	if err := self.enter(programImportRoomNew, programImportRoomInstalled); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			self.failed()
		}
	}()
	if err := self.unpack(ctx, args); err != nil {
		return nil, err
	}
	if _, _, err := self.agents(ctx); err != nil {
		return nil, err
	}
	if err := self.sealed(ctx, args.Seal); err != nil {
		if errors.Is(err, ErrProgramImportChanged) {
			// the snapshot's own files are not those that were installed
			err = fmt.Errorf("%w: %w", ErrProgramImportSnapshot, err)
		}
		return nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.start, self.snapshot, self.seal, self.restored = args.Start, args.Snapshot, args.Seal, true
	}()
	if err := self.args.Grant(ctx, args.Start.Harness); err != nil {
		return nil, fmt.Errorf("the gateway's grant for its harness: %w", err)
	}
	if err := self.drive(ctx); err != nil {
		return nil, err
	}
	if err := self.enter(programImportRoomInstalled, programImportRoomReady); err != nil {
		return nil, err
	}
	return &programImportSnapshotResult{Snapshot: args.Snapshot}, nil
}

// Whether err is the vault's word that a snapshot is gone, or is not what was written there. A vault that could not be
// read says nothing of it, and another start may read it, so its import is not to be set up again for that (§43.7).
func programImportSnapshotLost(err error) bool {
	return slices.ContainsFunc([]error{
		ErrEvsPathAbsent, ErrEvsErased, ErrEvsCollected, ErrEvsObjectMissing, ErrEvsSealInvalid, ErrEvsSegmentInvalid, ErrEvsEntryRefused, ErrEvsReadTooLarge,
	}, func(lost error) bool { return errors.Is(err, lost) })
}

// Reads the archive to the enclave's disk, checks its SHA-256, and only then unpacks it.
func (self *ProgramImportRoom) unpack(ctx context.Context, args *programImportRestoreArgs) error {
	file, err := self.scratch()
	if err != nil {
		return err
	}
	defer (&programImportRoomBody{file: file}).close()
	digest := newProgramImportDigest(file, self.settings.Layer.PackedMaxByteCount)
	if err := self.args.ReadVault(ctx, args.VaultId, args.Path, digest); err != nil {
		if programImportSnapshotLost(err) {
			err = fmt.Errorf("%w: %w", ErrProgramImportSnapshot, err)
		}
		return err
	}
	if digest.sum() != args.Snapshot {
		return ErrProgramImportSnapshot
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := os.MkdirAll(self.args.LayerPath, 0o755); err != nil {
		return err
	}
	layer, err := os.OpenRoot(self.args.LayerPath)
	if err != nil {
		return err
	}
	defer layer.Close()
	// Nothing ran in this incarnation, so nothing is there.
	if err := self.fresh(); err != nil {
		return err
	}
	return unpackProgramImportLayer(ctx, file, self.settings.Layer, layer)
}

// Starts the import's agent.
func (self *ProgramImportRoom) drive(ctx context.Context) error {
	self.stateLock.Lock()
	start, container := self.start, self.container
	self.stateLock.Unlock()
	if start == nil || container == nil {
		return ErrProgramImportChanged
	}
	driven, err := self.args.Driver.StartImport(self.ctx, &ProgramImportDriverStart{
		Name: start.Name, Harness: start.Harness, Model: start.Model, Container: container, User: self.settings.User.exec(),
		Home: "/" + programImportHomeFolder, Workspace: start.Workspace, Environment: start.Environment, Check: self.checkPayment,
	})
	if err != nil {
		return err
	}
	if driven == nil {
		return ErrProgramImportNoDriver
	}
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.driven != nil {
			return false
		}
		self.driven = driven
		return true
	}()
	if !held {
		driven.Close()
		return ErrProgramImportChanged
	}
	return ctx.Err()
}

// What the room says of itself to its owner.
type programImportRoomObservation struct {
	Phase    string             `json:"phase"`
	Revision Id                 `json:"revision"`
	Restored bool               `json:"restored"`
	Snapshot ProgramSha256      `json:"snapshot"`
	Seal     ProgramSha256      `json:"seal"`
	Agent    HarnessManageAgent `json:"agent"`
	Commands map[string]string  `json:"commands,omitempty"`
	Egress   EnclaveEgressMode  `json:"egress"`
	// By the call's id, nil where this enclave cannot say what its calls still hold.
	Holds map[string]uint64 `json:"holds"`
	// Whether an owner's runtime link is bound, without which every write is refused.
	Bound bool `json:"bound"`
	// How long it has had no turn and nobody attached, nil while it has either and before its agent started. No part of
	// what a revision stands for.
	IdleMillis *int64 `json:"idle_millis,omitempty"`
}

// The room's phase, and what it holds now.
func (self *ProgramImportRoom) observe(ctx context.Context) (*programImportRoomObservation, error) {
	egress := self.args.Egress()
	var holds map[string]uint64
	if held := self.args.Holds(); held != nil {
		holds = map[string]uint64{}
		for id, amount := range held {
			holds[id.String()] = amount
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	observed := &programImportRoomObservation{
		Phase: self.phase, Restored: self.restored, Snapshot: self.snapshot, Seal: self.seal, Egress: egress, Holds: holds, Bound: self.host != nil,
	}
	if self.driven != nil {
		select {
		case <-self.driven.Done():
			observed.Phase = programImportRoomFailed
		default:
			observed.Agent, observed.Commands = self.driven.Agent(), self.driven.Commands()
		}
	}
	idle := self.idle(observed)
	// the same state keeps its revision, so a review stands until something it showed changed
	raw, err := json.Marshal(observed)
	if err != nil {
		return nil, err
	}
	if self.observed != string(raw) {
		self.observed, self.revision = string(raw), NewId()
	}
	observed.Revision, observed.IdleMillis = self.revision, idle
	return observed, ctx.Err()
}

// How long the import has been idle, from the first look that found it so: a turn is seen as it begins (checkPayment)
// or while it runs, so its end is never taken for earlier than it was. The caller holds the lock.
func (self *ProgramImportRoom) idle(observed *programImportRoomObservation) *int64 {
	if observed.Phase != programImportRoomReady || self.driven == nil {
		return nil
	}
	now := self.args.Clock.Now()
	if observed.Agent.Status != AgentStateIdle || self.driven.Attached() {
		self.busy = true
		return nil
	}
	if self.busy || self.idleTime.IsZero() {
		self.busy, self.idleTime = false, now
	}
	idle := now.Sub(self.idleTime).Milliseconds()
	return &idle
}
