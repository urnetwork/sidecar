//go:build !ios_extension && !sidecar_http

// An enclave's entries (DESIGN-COMPUTE §26.4's Enclaves paragraph and devices table, §26.8's own view and live ask, §12.8,
// §11.10; R-LSTN-1, R-LSTN-3, D-LSTN-1, D-LSTN-9; LSTN-M14-01):
//
//	container  an enclave's daemon, root outside its agents' container, dumps the container's network namespace beside
//	           its own (listenersEnclaveDiscoverer, the namespace's opener listeners_discover_netns_linux.go's): each
//	           socket an agent opens there on every interface, or at the container's own address, is listed
//	           `<container address>:<port> (program)` in the enclave's own view with "map it"
//	           (LISTENERS_OWN_VIEW_CONTAINER), never in its published file, so never in the hook's listed set until a map
//	           lists it; a socket on the container's loopback, which no map reaches, is not listed. A UDP socket there is
//	           judged by the container's own ephemeral range, read in its namespace (§26.5's UDP rule), and the
//	           namespace's destruction notices reach the poll beside the daemon's own, so a closed container socket
//	           leaves at once as the daemon's do. The container's
//	           sockets reach its sponsor's consented devices by the live ask alone (listeners_ask.go), and a program in
//	           the container names itself, so its description is the enclave's word. A container that runs not holds no
//	           socket; a new first process, a restarted container, is dumped in its own namespace. A dump of the
//	           container's namespace that fails leaves its sockets out of that dump alone, logged once until one reads
//	           again: the daemon's own list, which its file and the hook's listed set follow, never waits on the
//	           container's namespace
//	ssh        the enclave's SSH server, `ssh` at its overlay address, port 22 (§12.4), the indexer enclave's saying it
//	           admits no one (§11.10): ListenersInputs.SshServer and SshAdmitsNone
//	map it     the sponsor's Map runs `ur bridge expose :<port>=<container address>:<port>` on the enclave over the
//	           sponsor's own `root` session (ListenersRootSession: SSH's client, listeners_enclave_session.go, the
//	           person's tap or terminal confirming that login, §12.8), whose expose then waits for the sponsor's approval as every expose does (I-8), the
//	           enclave signing the map as its host (D-LSTN-9); nothing here files a map itself, and nothing runs where no
//	           session is installed. The person's own act alone asks for it, never MCP, a hook, a run or a caller with a
//	           harness process among its ancestors. The address is the one the enclave's own view gave by the live ask.
//	           The map is then a listed `map` entry, which the listeners rule opens, and it ends with its incarnation,
//	           as the container's processes do
//	sponsor    an agents' enclave's incarnation (capability bit 3, §11.4) is its sponsor's: its admission names the
//	           member beside its two tags, so the person's devices ask it with their own (RefreshOwn) and it gives them
//	           its own view (listenersEnclaveSponsor)
//
// Nothing a dump holds reaches a log but counts (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The indexer enclave's SSH server's description (§11.10): it admits no one.
const ListenersDescriptionSshAdmitsNone = "ssh (ur ssh-server, admits no one)"

var (
	// No root session runs "map it" from this device: SSH's client is not installed here.
	ErrListenersMapUnavailable = errors.New("listeners: map it needs SSH's root session, which this device does not run")
	// The enclave lists no container socket at that protocol and port, as its last live answer gave its own view.
	ErrListenersMapNoEntry = errors.New("listeners: that enclave lists no container socket at that port; refresh it first")
	// The enclave's expose answered a failure: refused, or its approval not given in time.
	ErrListenersMapFailed = errors.New("listeners: the enclave's expose did not file the map")
)

// An enclave's agents' container as its daemon's listeners read it (ENC C§11.10): its first process, whose network
// namespace holds the container's sockets, and the address of the veth's container end, which a map dials.
type ListenersContainer interface {
	// The container's first process as the daemon sees it while the container runs; an error while it runs not.
	LeaderPid() (int, error)
	// The veth's container end's address.
	Address() netip.Addr
}

// ListenersContainer over the enclave's agents' container.
type listenersEnclaveContainer struct {
	container *EnclaveContainer
}

// The agents' container as the listeners read it.
func ListenersContainerOf(container *EnclaveContainer) ListenersContainer {
	return &listenersEnclaveContainer{container: container}
}

// See ListenersContainer.
func (self *listenersEnclaveContainer) LeaderPid() (int, error) {
	return self.container.LeaderPid()
}

// See ListenersContainer.
func (self *listenersEnclaveContainer) Address() netip.Addr {
	return self.container.Plan().Network.ContainerAddress
}

// Opens a discoverer inside the network namespace of process pid: Linux's sock_diag over sockets made there
// (listeners_discover_netns_linux.go); ErrListenersNoDiscovery on any other leg.
type listenersNamespaceOpen func(pid int) (ListenersDiscoverer, error)

// The container's discoverer (the file's container row): each dump in the namespace of the container's first process,
// its sockets marked with the container's address and that namespace's first ephemeral port; opened again at a new
// first process; none while the container runs not. The namespace's destruction notices are forwarded to one channel
// that outlives each namespace's discoverer, which the poll reads once. Safe for concurrent use as ListenersDiscoverer
// says.
type listenersContainerDiscoverer struct {
	container ListenersContainer
	open      listenersNamespaceOpen
	// fires after a socket the namespace's last dump listed is destroyed, holding at most one notice
	destroyed chan struct{}

	stateLock sync.Mutex
	// the first process the inner discoverer was opened in, and it; none before the first dump
	pid   int
	inner ListenersDiscoverer
	// ends the inner discoverer's forward of its notices, and closes once it has
	forwardStop chan struct{}
	forwardDone chan struct{}
	closed      bool
}

// The container's discoverer over open.
func newListenersContainerDiscoverer(container ListenersContainer, open listenersNamespaceOpen) *listenersContainerDiscoverer {
	return &listenersContainerDiscoverer{container: container, open: open, destroyed: make(chan struct{}, 1)}
}

// The discoverer of the namespace pid holds now: the one opened there, else a new one, the old closed and its notices'
// forward ended. Nil and the error where it does not open.
func (self *listenersContainerDiscoverer) innerFor(pid int) (ListenersDiscoverer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil, fmt.Errorf("%w: the container's discoverer is closed", ErrListenersNoDiscovery)
	}
	if self.inner != nil && self.pid == pid {
		return self.inner, nil
	}
	self.dropWithLock()
	inner, err := self.open(pid)
	if err != nil {
		return nil, err
	}
	self.pid, self.inner = pid, inner
	if notices := inner.Destroyed(); notices != nil {
		stop, done := make(chan struct{}), make(chan struct{})
		self.forwardStop, self.forwardDone = stop, done
		go self.forward(notices, stop, done)
	}
	return inner, nil
}

// Forwards notices, one namespace's discoverer's, to the container's channel until stop closes; a notice already
// waiting there answers both, since one dump does.
func (self *listenersContainerDiscoverer) forward(notices <-chan struct{}, stop chan struct{}, done chan struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			return
		case <-notices:
		}
		select {
		case self.destroyed <- struct{}{}:
		default:
		}
	}
}

// Ends the notices' forward of the discoverer opened, waiting for it, then closes that discoverer and answers its
// Close's error; nil where none is open.
func (self *listenersContainerDiscoverer) dropWithLock() error {
	if self.forwardStop != nil {
		close(self.forwardStop)
		<-self.forwardDone
		self.forwardStop, self.forwardDone = nil, nil
	}
	if self.inner == nil {
		return nil
	}
	err := self.inner.Close()
	self.inner = nil
	return err
}

// The discoverer opened now, nil for none.
func (self *listenersContainerDiscoverer) current() ListenersDiscoverer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.inner
}

// Closes the discoverer opened, the container having stopped.
func (self *listenersContainerDiscoverer) drop() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dropWithLock()
}

// See ListenersDiscoverer: the container's sockets, each with the container's address and its namespace's first
// ephemeral port, as read at this dump; none while it runs not, its sockets having ended with it; an error, a cut dump,
// where its namespace's tables do not open or read.
func (self *listenersContainerDiscoverer) Dump(ctx context.Context) ([]*ListenersSocket, error) {
	pid, err := self.container.LeaderPid()
	if err != nil {
		self.drop()
		return []*ListenersSocket{}, nil
	}
	address := self.container.Address()
	if !address.IsValid() {
		return nil, fmt.Errorf("%w: the container has no address", ErrListenersNoDiscovery)
	}
	inner, err := self.innerFor(pid)
	if err != nil {
		return nil, err
	}
	sockets, err := inner.Dump(ctx)
	if err != nil {
		return nil, err
	}
	first := inner.EphemeralFirstPort()
	for _, socket := range sockets {
		socket.ContainerAddress = address.Unmap()
		socket.EphemeralFirstPort = first
	}
	return sockets, nil
}

// See ListenersDiscoverer.
func (self *listenersContainerDiscoverer) Owners(ctx context.Context, sockets []*ListenersSocket) error {
	inner := self.current()
	if inner == nil {
		return nil
	}
	return inner.Owners(ctx, sockets)
}

// See ListenersDiscoverer: the notices of each namespace's discoverer opened, forwarded (the type's comment).
func (self *listenersContainerDiscoverer) Destroyed() <-chan struct{} {
	return self.destroyed
}

// See ListenersDiscoverer.
func (self *listenersContainerDiscoverer) EphemeralFirstPort() uint16 {
	if inner := self.current(); inner != nil {
		return inner.EphemeralFirstPort()
	}
	return 0
}

// See ListenersDiscoverer.
func (self *listenersContainerDiscoverer) Close() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	return self.dropWithLock()
}

// An enclave daemon's discoverer (the file's container row): its own namespaces' sockets and its agents' container's,
// and both discoverers' destruction notices joined into one channel, which a goroutine started with it forwards to until
// Close. Safe for concurrent use as ListenersDiscoverer says.
type listenersEnclaveDiscoverer struct {
	// nil where the daemon's own tables do not open
	own       ListenersDiscoverer
	container ListenersDiscoverer
	log       Logger
	// both discoverers' notices, holding at most one; nil where neither sends any
	destroyed chan struct{}
	// ends the notices' join, and closes once it has; nil with no join
	joinStop chan struct{}
	joinDone chan struct{}

	stateLock sync.Mutex
	// whether the container's last dump failed, so the next failure logs nothing
	containerFailed bool
	closed          bool
}

// The enclave daemon's discoverer over own, its own tables, and container, its agents' container: Linux's opener of the
// container's namespace on that leg (listeners_discover_netns_linux.go), none on any other. log takes the container's
// failed dumps, as counts and states alone.
func NewListenersEnclaveDiscoverer(own ListenersDiscoverer, container ListenersContainer, settings *ListenersSettings, log Logger) (ListenersDiscoverer, error) {
	if container == nil {
		return nil, fmt.Errorf("%w: an enclave discoverer needs its container", errInvalidSettings)
	}
	return newListenersEnclaveDiscoverer(own, newListenersContainerDiscoverer(container, listenersOpenInNamespace(listenersSettingsOrDefault(settings))), log), nil
}

// The joined discoverer over own and container, its notices' join running.
func newListenersEnclaveDiscoverer(own ListenersDiscoverer, container ListenersDiscoverer, log Logger) *listenersEnclaveDiscoverer {
	self := &listenersEnclaveDiscoverer{own: own, container: container, log: loggerOrDefault(log)}
	var ownNotices <-chan struct{}
	if own != nil {
		ownNotices = own.Destroyed()
	}
	containerNotices := container.Destroyed()
	if ownNotices != nil || containerNotices != nil {
		self.destroyed = make(chan struct{}, 1)
		self.joinStop, self.joinDone = make(chan struct{}), make(chan struct{})
		go self.join(ownNotices, containerNotices)
	}
	return self
}

// Forwards the daemon's own notices and the container's to the joined channel until Close; a notice already waiting
// there answers both, since one dump does. A nil channel of the two sends nothing.
func (self *listenersEnclaveDiscoverer) join(own <-chan struct{}, container <-chan struct{}) {
	defer close(self.joinDone)
	for {
		select {
		case <-self.joinStop:
			return
		case <-own:
		case <-container:
		}
		select {
		case self.destroyed <- struct{}{}:
		default:
		}
	}
}

// See ListenersDiscoverer: the daemon's own sockets, then the container's. A cut dump of the daemon's own tables, or a
// dump whose context ended, cuts the dump; a failed dump of the container's namespace leaves the container's sockets
// out of this dump alone (the file's container row), logged at the first failure and at the first read after one.
func (self *listenersEnclaveDiscoverer) Dump(ctx context.Context) ([]*ListenersSocket, error) {
	sockets := []*ListenersSocket{}
	if self.own != nil {
		own, err := self.own.Dump(ctx)
		if err != nil {
			return nil, err
		}
		sockets = append(sockets, own...)
	}
	container, err := self.container.Dump(ctx)
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	failed := err != nil
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		changed := self.containerFailed != failed
		self.containerFailed = failed
		return changed
	}()
	if changed {
		if failed {
			self.log.Infof("[listeners] the agents' container's namespace did not dump; its sockets are out of the list until it does")
		} else {
			self.log.Infof("[listeners] the agents' container's namespace dumps again")
		}
	}
	if failed {
		return sockets, nil
	}
	return append(sockets, container...), nil
}

// See ListenersDiscoverer: each socket's owner by the discoverer of its namespace.
func (self *listenersEnclaveDiscoverer) Owners(ctx context.Context, sockets []*ListenersSocket) error {
	own, container := []*ListenersSocket{}, []*ListenersSocket{}
	for _, socket := range sockets {
		if socket.ContainerAddress.IsValid() {
			container = append(container, socket)
		} else {
			own = append(own, socket)
		}
	}
	var errs []error
	if self.own != nil && 0 < len(own) {
		errs = append(errs, self.own.Owners(ctx, own))
	}
	if 0 < len(container) {
		errs = append(errs, self.container.Owners(ctx, container))
	}
	return errors.Join(errs...)
}

// See ListenersDiscoverer: the daemon's own notices and the container's, joined; nil where neither sends any.
func (self *listenersEnclaveDiscoverer) Destroyed() <-chan struct{} {
	if self.destroyed == nil {
		return nil
	}
	return self.destroyed
}

// See ListenersDiscoverer: the daemon's own, else the container's; each container socket carries its own besides.
func (self *listenersEnclaveDiscoverer) EphemeralFirstPort() uint16 {
	if self.own != nil {
		return self.own.EphemeralFirstPort()
	}
	return self.container.EphemeralFirstPort()
}

// See ListenersDiscoverer: the notices' join ended first, then both discoverers closed; a second Close does nothing.
func (self *listenersEnclaveDiscoverer) Close() error {
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		closed := self.closed
		self.closed = true
		return closed
	}()
	if closed {
		return nil
	}
	if self.joinStop != nil {
		close(self.joinStop)
		<-self.joinDone
	}
	var errs []error
	if self.own != nil {
		errs = append(errs, self.own.Close())
	}
	errs = append(errs, self.container.Close())
	return errors.Join(errs...)
}

// What runs a command on an enclave as root over the sponsor's own session (the file's map it row): SSH's client
// (SSH-M14-05's SshClient.Run), the `root` login confirmed by the person's tap or terminal before the command runs
// (§12.8). Implementations are safe for concurrent use.
type ListenersRootSession interface {
	// Runs argv on enclaveId as root and answers its end; an error where no session opened or the command did not end.
	RunAsRoot(ctx context.Context, enclaveId Id, argv []string) (*ListenersRootRun, error)
}

// How a command run as root ended.
type ListenersRootRun struct {
	ExitCode int
	// what the command printed, the enclave's words: never logged, never a model's
	Output string
}

// "map it"'s command (the file's map it row): `ur bridge expose :<port>=<address>:<port>`, --udp for a UDP socket.
func ListenersMapArgv(proto protocol.ListenersProtocol, port uint16, address netip.Addr) []string {
	argv := []string{"ur", "bridge", "expose", fmt.Sprintf(":%d=%s", port, netip.AddrPortFrom(address.Unmap(), port))}
	if proto == protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		argv = append(argv, "--udp")
	}
	return argv
}

// "map it" (the file's map it row): the person's own act alone, as `ur ssh <enclave> --user root ur bridge expose …`
// is; the enclave's container socket at proto and port as its last live answer gave it; then the expose on the enclave
// over session, or the component's own where nil, within MapTimeout, its approval waited for there.
// ErrListenersMapUnavailable with neither, the closed direction; ErrListenersMapFailed, with the run, where the expose answered a failure.
func (self *ListenersComponent) Map(ctx context.Context, origin SidecarActOrigin, harnessAncestor bool, enclaveId Id,
	proto protocol.ListenersProtocol, port uint16, session ListenersRootSession) (*ListenersRootRun, error) {
	if err := listenersCheckPersonAct(origin, harnessAncestor); err != nil {
		return nil, err
	}
	viewer, err := self.Viewer()
	if err != nil {
		return nil, err
	}
	address, ok := viewer.liveContainerAddress(enclaveId, proto, port)
	if !ok {
		return nil, ErrListenersMapNoEntry
	}
	if session == nil {
		session = self.args.RootSession
	}
	if session == nil {
		return nil, ErrListenersMapUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.MapTimeout)
	defer cancel()
	testHookBarrier("listeners_enclave.map.before", "")
	run, err := session.RunAsRoot(ctx, enclaveId, ListenersMapArgv(proto, port, address))
	testHookBarrier("listeners_enclave.map.after", "")
	if err != nil {
		return nil, err
	}
	if run == nil || run.ExitCode != 0 {
		return run, ErrListenersMapFailed
	}
	return run, nil
}

// The address of hostId's container socket at proto and port, as its newest live answer gave its own view; false where
// none did.
func (self *ListenersViewer) liveContainerAddress(hostId Id, proto protocol.ListenersProtocol, port uint16) (netip.Addr, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	live := self.live[hostId]
	if live == nil {
		return netip.Addr{}, false
	}
	for _, entry := range live.own {
		if entry.GetOwnView() != protocol.ListenersOwnView_LISTENERS_OWN_VIEW_CONTAINER || entry.GetProto() != proto || entry.GetPort() != uint32(port) {
			continue
		}
		address, err := netip.ParseAddr(entry.GetBind())
		if err != nil || !address.Unmap().Is4() {
			continue
		}
		return address.Unmap(), true
	}
	return netip.Addr{}, false
}

// An agents' enclave's sponsor (the file's sponsor row): the member its incarnation's admission names beside its tags,
// capability bit 3, while that member stands; false for any other sidecar.
func listenersEnclaveSponsor(view AclAuthView, hostId Id) (Id, bool) {
	host := view.Sidecar(hostId)
	if host == nil || !host.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE) {
		return Id{}, false
	}
	memberId, err := IdFromBytes(host.Row.GetMemberId())
	if err != nil || memberId == (Id{}) || view.Member(memberId) == nil {
		return Id{}, false
	}
	return memberId, true
}

// Whether a config row is an agents' enclave's incarnation, and its sponsor, the member its admission names.
func listenersRowEnclaveSponsor(row *bridge.SidecarRow) (Id, bool) {
	if row == nil || row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE) == 0 {
		return Id{}, false
	}
	memberId, err := IdFromBytes(row.GetMemberId())
	if err != nil || memberId == (Id{}) {
		return Id{}, false
	}
	return memberId, true
}
