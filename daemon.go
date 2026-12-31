//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The daemon's local IPC (§5.8, D-CORE-9): one ur daemon per instance, kept single by a flock on <state>/lock, serving
// a Unix socket in a 0700 directory, or on Windows a named pipe whose DACL admits the user's SID alone, to callers of
// its own uid (owner decision 84). Each session opens with §5.8's hello, then speaks JSON-RPC 2.0 for control and hook
// (daemon_rpc.go), carries one §9 stream for socket (daemon_socket.go), or hands its stream to the mode's
// DaemonModeHandler: mcp (§16's go-sdk, which cli/ injects, since the root never imports mcp/) and git (§11.11). The
// mode selects a protocol, never a privilege.
//
// Nothing here writes to stdout, which the MCP relay owns: logs go to settings' Log. A line past the request bound
// closes its session. An auto-spawned daemon exits once no session is open and none has made a request for
// IdleExitTimeout, unless its busy rule holds (mail, sockets, bridge, an indexer, a gateway grant or a model pull);
// one a unit runs never idles out.
//
// A Daemon is safe for concurrent use: methods and modes register before or while it serves.

package sidecar

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

var (
	// A method or mode registered twice, or with no name or handler.
	ErrDaemonRegistration = errors.New("daemon registration refused")
)

// What a host runs a Daemon with: the instance's paths and the rules the host decides. Numbers come from Local, the
// settings' only source of defaults.
type DaemonSettings struct {
	// The instance name (§5.9).
	Instance string
	// <state>, holding the lock.
	StateDirectory string
	// The socket or pipe path. Empty: §5.9's for the instance (DaemonSocketPath).
	SocketPath string
	// The request bound, its timeout and the idle exit.
	Local *SidecarLocalSettings
	// How a caller's ancestry is read while no network is hosted; each hosted network has its own. Nil:
	// DefaultSidecarSettings().Ingest.
	Ingest *SidecarIngestSettings
	// The daemon was spawned by a ur that found none running, and exits when idle. A unit-run daemon sets false
	// and never idles out (§5.8).
	AutoSpawned bool
	// The host's additional idle rule, including gateway grants and model pulls. Nil adds no rule.
	Busy func() bool
	// Drains host-owned work that needs the instance lock. Called after closing the daemon's sessions and
	// before releasing the lock.
	BeforeUnlock func()
	// The caller gives the lock back with ReleaseLock once Run has returned and it has closed what else it opened under
	// it, its Sidecars among them: another daemon that took the lock before would write the same state. False gives it
	// back as Run returns.
	HoldLock bool
	// The version a hello must name. Empty is a development build's, and matches only another's.
	Version string
	// The daemon runs in the URnetwork app's own process, which its refusal of a hello says.
	InApp bool
	// --listen: the addresses the local services bind, each an IP literal (DaemonLocalListen). Empty: every interface,
	// 0.0.0.0 and :: (owner decision 84), plaintext staying on loopback all the same (owner decision 130).
	Listen []string
	// §12's ResolveNetworkLabel over the networks this client belongs to, which `.ur`, a call's network argument, a
	// git session's <net> and a socket address's resolve through. Nil: each hosted network's own label table, which
	// its DnsClient and its label refresh feed (daemon_labels.go), as ur daemon resolves.
	Labels NetworkLabelResolver
	// The user root those labels sit under, such as dns.yml names: ur daemon's SidecarSettings.UserRoot. Empty: the
	// hosted networks' tables resolve no name, so only a network id or the only network names one.
	LabelRoot string
	// $HOME, which bounds the search for `.ur` (§5.8). Empty: the OS's.
	Home string
	// The home folder of the account the daemon runs as, by the system's own list and not by $HOME, or empty for none:
	// where the person's other instances are looked for (daemon_first_sign_in.go). Nil: the OS's.
	AccountHome func() string
	// `.ur`'s format limits and the bounds on reading a project's git config (daemon_project.go). Nil:
	// DefaultSidecarProjectSettings().
	Project *SidecarProjectSettings
	// The member's claims setting from the harness config in the author's vault (daemon_claims.go). Nil reads each
	// hosted network's own (daemon_claims_config.go).
	Claims SidecarClaimsConfig
	// The processes that call the daemon. Nil: the system's.
	Processes ProcessTable
	// Nil is real time.
	Clock Clock
	// Nil is no logging. Never stdout.
	Log Logger
	// What the bytes of a call's params become as its handler ends: 0, and 0xff in tests, where a handler that kept them
	// then reads no JSON and fails loudly.
	EndedParamsFill byte
}

// Serves one session of a mode the daemon does not speak itself, mcp or git, from the hello on: stream reads what
// follows the hello and writes the session's answers. Returns when the session ends; the daemon closes the stream.
type DaemonModeHandler func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error

// The local daemon of one instance. Construct with NewDaemon, which takes the lock and listens; Run serves.
type Daemon struct {
	settings *DaemonSettings
	clock    Clock
	log      Logger
	lock     io.Closer
	listener net.Listener

	ctx    context.Context
	cancel context.CancelFunc

	stateLock sync.Mutex
	// the peer check, a seam a test replaces to stand for another uid
	peerAllowed func(conn net.Conn) error
	methods     map[string]*DaemonMethod
	modes       map[string]DaemonModeHandler
	sessions    map[net.Conn]bool
	// what ended Run other than a close
	err error
	// Confirmed background creates count as activity and finish before the instance lock is released.
	cloudCreateCount int
	cloudCreates     sync.WaitGroup
	// the last time a session opened, a request arrived or was answered, for the idle exit
	lastActivity time.Time
	// the last request that somebody asked for, as it came or was answered, for auto-lock: a quiet one doesn't count
	lastAsked time.Time
	// the daemon ends once idle: AutoSpawned's at its start, then SetIdleExit's
	idleExit bool
	// the requests being answered now, during which no idle time runs (answerRequest)
	answeringCount int
	// the instance's keychain, and the method that opens it by a pass (ServeKeychain)
	keychain             *SidecarInstance
	keychainUnlockMethod string
	// raised whenever a session opens or closes or a request arrives, so the idle loop re-reads
	activity *MonitorValue[uint64]
	// raised by each hello of another release, which is refused (OtherVersionHello)
	otherVersions *MonitorValue[uint64]
	closed        bool
	// the idle exit closed it, and no word of another's
	idledOut bool
	// the local services' listeners open, for ur status (daemon_local.go)
	localListeners map[*DaemonLocalListener]bool
	// the Sidecar of each network hosted (daemon_networks.go)
	networkIdSidecars map[Id]*Sidecar
	// the Sidecar in no network, which the next login takes; nil for none (daemon_networks.go)
	waitingSidecar *Sidecar
	// what ends each hosted network's question whether the daemon is at work
	removeBusyChecks map[Id]func()
	// An explicitly provisioned native network may have a keeper.
	enclaveKeepers map[Id]daemonEnclaveRegistration
	// the sockets and shares the daemon holds (daemon_socket.go), made on first use
	sockets *DaemonSockets
	// the IMAP server and its listener (mail_imap.go), made on first use: a *DaemonMailImap on the legs that build it
	mailImap any
	// git's http front and its listener (evs_local_http_daemon.go), made on first use: a *DaemonGitHttp
	gitHttp any
	// git's ssh front and its listener (evs_local_ssh_daemon.go), made on first use: a *DaemonGitSsh
	gitSsh any
	// the submission server and its listener (mail_submission.go), made on first use: a *DaemonMailSubmission
	mailSubmission any
	// the ring of the attached Sidecars' events, which the events method long-polls (daemon_events.go), made on first
	// use
	events *DaemonEvents
	// the host's platform authenticator, which the daemon's presence prompt asks (daemon_presence.go); nil for none
	presenceProvider PresenceProvider
	// the acts a remote-mode app's calls hold between them (daemon_approvals.go), made on first use
	presenceActs *daemonPresenceActs
	// the computer's own unlock, which the daemon asks for before a login's secret leaves it (person_unlock.go); nil
	// for none
	personUnlock PersonUnlock
	// its prompts, one at a time for every method that asks; made on first use
	unlockDesk *PersonUnlockDesk
	// the web browsers that may ask for logins (mail_browser_daemon.go); nil before the first call
	mailBrowserDesk *MailBrowserDesk
	// the last unlock for each network's first set-up (daemon_network_start.go)
	networkIdStartUnlocks map[Id]*daemonStartUnlock
}

// Takes the instance's lock and listens on its socket or pipe. ErrDaemonRunning when another daemon holds the lock.
// A stale socket file is removed only once the lock is held, since only the lock's holder may own the path.
func NewDaemon(ctx context.Context, settings *DaemonSettings) (*Daemon, error) {
	if settings == nil || settings.Local == nil || !isSidecarInstanceName(settings.Instance) || settings.StateDirectory == "" {
		return nil, fmt.Errorf("%w: a daemon needs its instance, state directory and local settings", errInvalidSettings)
	}
	lock, err := acquireDaemonLock(settings.StateDirectory)
	if err != nil {
		return nil, err
	}
	socketPath := settings.SocketPath
	if socketPath == "" {
		socketPath, err = DaemonSocketPath(settings.Instance)
		if err != nil {
			lock.Close()
			return nil, err
		}
	}
	listener, err := listenDaemon(socketPath, settings.Local)
	if err != nil {
		lock.Close()
		return nil, err
	}
	return newDaemonOn(ctx, settings, lock, listener), nil
}

// A Daemon on a lock and listener already held.
func newDaemonOn(ctx context.Context, settings *DaemonSettings, lock io.Closer, listener net.Listener) *Daemon {
	cancelCtx, cancel := context.WithCancel(ctx)
	clock := clockOrReal(settings.Clock)
	log := settings.Log
	if log == nil {
		log = NewNoopLogger()
	}
	return &Daemon{
		settings:     settings,
		clock:        clock,
		log:          log,
		lock:         lock,
		listener:     listener,
		peerAllowed:  checkDaemonPeer,
		ctx:          cancelCtx,
		cancel:       cancel,
		methods:      map[string]*DaemonMethod{},
		modes:        map[string]DaemonModeHandler{},
		sessions:     map[net.Conn]bool{},
		lastActivity: clock.Now(),
		lastAsked:    clock.Now(),
		idleExit:     settings.AutoSpawned,
		activity:     NewMonitorValue[uint64](0),

		otherVersions: NewMonitorValue[uint64](0),
	}
}

// Adds a control method (§5.8). A name taken already is refused, so two areas cannot shadow each other.
func (self *Daemon) RegisterMethod(method *DaemonMethod) error {
	if method == nil || method.Name == "" || method.Handler == nil {
		return fmt.Errorf("%w: a method needs a name and a handler", ErrDaemonRegistration)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.methods[method.Name]; ok {
		return fmt.Errorf("%w: method %s is registered", ErrDaemonRegistration, method.Name)
	}
	copied := *method
	self.methods[method.Name] = &copied
	return nil
}

// Adds the handler of a mode the daemon does not speak itself, mcp, git, git-hook, harness-rpc or web. control and hook
// are the daemon's own.
func (self *Daemon) RegisterMode(mode string, handler DaemonModeHandler) error {
	if !daemonRegisteredMode(mode) || handler == nil {
		return fmt.Errorf("%w: only mcp, git, git-hook, harness-rpc and web take a handler", ErrDaemonRegistration)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.modes[mode]; ok {
		return fmt.Errorf("%w: mode %s is registered", ErrDaemonRegistration, mode)
	}
	self.modes[mode] = handler
	return nil
}

// Whether mode is one an area serves through RegisterMode.
func daemonRegisteredMode(mode string) bool {
	switch mode {
	case DaemonModeMcp, DaemonModeGit, DaemonModeGitHook, DaemonModeHarnessRpc, DaemonModeWeb:
		return true
	}
	return false
}

// Replaces the peer check, for a test standing for another uid.
func (self *Daemon) setPeerCheck(check func(conn net.Conn) error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.peerAllowed = check
}

// The method registered under name.
func (self *Daemon) method(name string) (*DaemonMethod, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	method, ok := self.methods[name]
	return method, ok
}

// The handler registered for mode.
func (self *Daemon) mode(mode string) (DaemonModeHandler, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	handler, ok := self.modes[mode]
	return handler, ok
}

// Where the daemon listens.
func (self *Daemon) Addr() net.Addr {
	return self.listener.Addr()
}

// Serves until ctx ends, Close, or an auto-spawned daemon's idle exit, then closes sessions, drains host-owned work
// and releases the lock, which HoldLock leaves to ReleaseLock. Returns nil for an idle exit or a close.
func (self *Daemon) Run() error {
	defer self.shutdown()
	go self.idle()
	failed := func(err error) error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.err = err
		return err
	}
	for {
		conn, err := self.listener.Accept()
		if err != nil {
			if self.ctx.Err() != nil {
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return failed(err)
		}
		if !self.openSession(conn) {
			conn.Close()
			continue
		}
		go self.serve(conn)
	}
}

// The error Run returns, nil for an idle exit or a close: for BeforeUnlock, which runs before Run has returned it.
func (self *Daemon) Err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.err
}

// Whether the idle exit ended the daemon, and not another ur's word, its unit's daemon or its host's close, which end an
// auto-spawned daemon too: for what its host's logs say of the end.
func (self *Daemon) IdledOut() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.idledOut
}

// Stops serving. Safe to call again.
func (self *Daemon) Close() {
	self.cancel()
	self.listener.Close()
}

// Gives the instance's lock back, for a caller whose settings hold it past Run. Safe to call again.
func (self *Daemon) ReleaseLock() {
	self.lock.Close()
}

// Closes the listener and every session, drains host-owned work, and releases the lock unless its caller holds it.
func (self *Daemon) shutdown() {
	self.cancel()
	self.listener.Close()
	conns := func() []net.Conn {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		conns := make([]net.Conn, 0, len(self.sessions))
		for conn := range self.sessions {
			conns = append(conns, conn)
		}
		return conns
	}()
	for _, conn := range conns {
		conn.Close()
	}
	self.cloudCreates.Wait()
	sockets := func() *DaemonSockets {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.sockets
	}()
	if sockets != nil {
		sockets.close()
	}
	self.stopEnclaveKeepers()
	if self.settings.BeforeUnlock != nil {
		self.settings.BeforeUnlock()
	}
	if !self.settings.HoldLock {
		self.ReleaseLock()
	}
}

// Notes a session, false once shut down.
func (self *Daemon) openSession(conn net.Conn) bool {
	opened := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.sessions[conn] = true
		self.lastActivity = self.clock.Now()
		return true
	}()
	if opened {
		self.touchActivity()
	}
	return opened
}

// Forgets a session.
func (self *Daemon) closeSession(conn net.Conn) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.sessions, conn)
		self.lastActivity = self.clock.Now()
	}()
	self.touchActivity()
}

// Before what somebody asked for: holds off auto-lock, and opens a keychain that auto-lock closed for a session that may
// (§5.9). One that stays shut is the request's to answer.
func (self *Daemon) useKeychains(hello *DaemonHello) {
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.Local.RequestTimeout)
	defer cancel()
	mayOpen := sync.OnceValue(func() bool { return self.mayOpenKeychains(withDaemonPeer(ctx, hello), hello) })
	keychain := func() *SidecarInstance {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.keychain
	}()
	// read once for all networks of the instance, and a key store that just refused not again (SidecarInstance.Reopen)
	isOpen := true
	if keychain != nil {
		if state, _ := keychain.State(); state != SidecarInstanceOpen {
			isOpen = mayOpen() && keychain.Reopen()
		}
	}
	for _, sidecar := range self.runningSidecars() {
		if !sidecar.touchOpen() && (isOpen || sidecar.instance != keychain) && mayOpen() {
			sidecar.Use(ctx)
		}
	}
}

// Notes a request, which holds off the idle exit.
func (self *Daemon) noteRequest() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.lastActivity = self.clock.Now()
	}()
	self.touchActivity()
}

// Closed by the next hello of another release, which this daemon refuses: a ur of that release may have asked, outside the
// socket, for this daemon to restart.
func (self *Daemon) OtherVersionHello() <-chan struct{} {
	_, changed := self.otherVersions.Get()
	return changed
}

// Wakes the idle loop to re-read the sessions and the last activity.
func (self *Daemon) touchActivity() {
	self.activity.Update(func(count uint64) uint64 { return count + 1 })
}

// The idle exit (§5.8): an auto-spawned daemon with IdleExitTimeout set closes once no session is open and none has
// made a request for that long, unless something keeps it busy (daemon_idle.go), which it asks again each timeout.
// Never for a unit-run daemon, unless SetIdleExit says so.
func (self *Daemon) idle() {
	timeout := self.settings.Local.IdleExitTimeout
	if timeout <= 0 {
		return
	}
	for {
		_, changed := self.activity.Get()
		// the idle exit's time, waited for itself (QD-1425)
		idleAt, idle := self.idleAt()
		if idle && !self.clock.Now().Before(idleAt) {
			if self.busy() {
				idleAt = self.clock.Now().Add(timeout)
			} else {
				// A session may open while the busy rule runs. Recheck and shut admission atomically.
				exiting := func() bool {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					if !self.idleExit || 0 < len(self.sessions) || 0 < self.cloudCreateCount || !self.lastActivity.Add(timeout).Equal(idleAt) {
						return false
					}
					self.closed = true
					// a close that came first ended it, and this look only read the time after it
					self.idledOut = self.ctx.Err() == nil
					return true
				}()
				if !exiting {
					continue
				}
				self.log.Infof("[daemon]idle for %s, exiting", timeout)
				self.Close()
				return
			}
		}
		if !idle {
			select {
			case <-self.ctx.Done():
				return
			case <-changed:
			}
			continue
		}
		select {
		case <-self.ctx.Done():
			return
		case <-changed:
		case <-ClockAfterAt(self.clock, idleAt):
		}
	}
}

// One session: the peer check, the hello, then the mode's protocol.
func (self *Daemon) serve(conn net.Conn) {
	defer self.closeSession(conn)
	defer conn.Close()
	peerAllowed := func() func(conn net.Conn) error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.peerAllowed
	}()
	if err := peerAllowed(conn); err != nil {
		self.log.Warningf("[daemon]refused a session: %s", err)
		return
	}
	// before the caller's first line is waited for, which it may send long after the process that connected has ended
	peer := daemonPeerProcess(conn)
	reader := bufio.NewReaderSize(conn, self.settings.Local.SessionBufferByteCount)
	line, err := readDaemonLine(reader, self.settings.Local.HelloByteCount)
	if err != nil {
		return
	}
	hello, code, err := parseDaemonHello(line, self.settings.Version, self.settings.Local.HelloByteCount)
	if err == nil {
		hello.setPeer(peer)
	}
	answer := &daemonHelloAnswer{UrLocal: daemonLocalProtocol, Version: self.settings.Version, Error: code, InApp: code != "" && self.settings.InApp}
	var handler DaemonModeHandler
	if err == nil && daemonRegisteredMode(hello.Mode) {
		var ok bool
		handler, ok = self.mode(hello.Mode)
		if !ok {
			answer.Error = DaemonHelloErrorMode
		}
	}
	if err == nil && hello.Mode == DaemonModeSocket {
		// the daemon's own, as control and hook are: its sockets live here
		handler = self.Sockets().serveSession
	}
	if code == DaemonHelloErrorVersionSkew {
		self.otherVersions.Update(func(count uint64) uint64 { return count + 1 })
	}
	encoded, _ := json.Marshal(answer)
	// a hook sends its event with the hello and may have left by now (§16.7): the event counts all the same
	if _, err := conn.Write(append(encoded, '\n')); err != nil && (hello == nil || hello.Mode != DaemonModeHook) || answer.Error != "" {
		if answer.Error != "" && self.log.V(1).Enabled() {
			self.log.Infof("[daemon]refused a hello: %s", answer.Error)
		}
		return
	}
	self.noteRequest()
	if handler != nil {
		if hello.Mode == DaemonModeGit || hello.Mode == DaemonModeGitHook {
			// one transfer, or one hook of it, is one request, silent while it reads or seals a long history
			defer self.answerRequest()()
		}
		self.noteStreamRequest()
		self.useKeychains(hello)
		stream := &daemonSessionStream{reader: reader, conn: conn, requested: self.noteStreamRequest}
		if err := handler(self.ctx, hello, stream); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[daemon]a %s session ended: %s", hello.Mode, err)
		}
		return
	}
	self.serveRpc(reader, conn, &daemonSession{hello: hello})
}

// control and hook: one JSON-RPC request a line, each answered before the next is taken, each under the request
// timeout, a Long method's aside. A goroutine of the session reads its lines, at most one ahead of the request being answered, so the end of
// the session is seen while a request runs: session.done closes then, which DaemonCall.SessionDone carries to a long
// poll (daemon_events.go). A session that sent its next line meanwhile is seen to end once that line is taken. A line
// past the request bound, or one that does not end, closes the session once the requests before it are answered.
func (self *Daemon) serveRpc(reader *bufio.Reader, conn net.Conn, session *daemonSession) {
	lines := make(chan []byte)
	done := make(chan struct{})
	// closed once this returns, so a reader holding a line nobody takes ends; serve's close of conn ends its read
	served := make(chan struct{})
	defer close(served)
	session.done = done
	go func() {
		defer close(done)
		for {
			line, err := readDaemonLine(reader, self.settings.Local.RequestByteCount)
			if err != nil {
				if errors.Is(err, errDaemonLineTooLong) {
					self.log.Warningf("[daemon]a request past %d bytes closed its session", self.settings.Local.RequestByteCount)
				}
				return
			}
			select {
			case lines <- line:
			case <-served:
				return
			}
		}
	}()
	writer := bufio.NewWriter(conn)
	// a call's notifications and its answer share the writer: a notification goes out only while its own request is
	// the one being answered, so none follows the answer, nor one a timed-out handler sends into a later request's
	writeLock := sync.Mutex{}
	answering := uint64(0)
	requestCount := uint64(0)
	for {
		var line []byte
		select {
		case line = <-lines:
		case <-done:
			// every line taken was answered: a line is handed over before the reader can see the end after it
			return
		}
		self.noteRequest()
		requestCount += 1
		if session.hello.Mode == DaemonModeControl {
			request := requestCount
			session.notify = func(method string, params any) error {
				if err := checkDaemonReplyTo(params, self.settings.Local.ReplyMaxDepth); err != nil {
					return err
				}
				encodedParams, err := json.Marshal(params)
				if err != nil {
					return err
				}
				encoded, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Method: method, Params: encodedParams})
				if err != nil {
					return err
				}
				writeLock.Lock()
				defer writeLock.Unlock()
				if answering != request {
					return errDaemonNotifyEnded
				}
				if _, err := writer.Write(append(encoded, '\n')); err != nil {
					return err
				}
				return writer.Flush()
			}
			func() {
				writeLock.Lock()
				defer writeLock.Unlock()
				answering = request
			}()
		}
		response := self.dispatch(line, session, func(handler func(ctx context.Context) (any, error)) (any, error, bool) {
			// decoded by now, and it may hold a secret: it goes before a handler that waits for a person
			clear(line)
			return self.runBounded(handler)
		})
		clear(line)
		// from here the answer alone writes: a notification of this request finished before this lock, and none starts
		func() {
			writeLock.Lock()
			defer writeLock.Unlock()
			answering = 0
		}()
		if response == nil {
			continue
		}
		if response.unlocked != nil {
			// past the writer and the encoder, whose buffers are kept for later replies
			_, err := conn.Write(response.unlocked)
			clear(response.unlocked)
			if err != nil {
				return
			}
			continue
		}
		encoded, err := json.Marshal(response)
		if err != nil {
			return
		}
		if _, err := writer.Write(append(encoded, '\n')); err != nil {
			return
		}
		if err := writer.Flush(); err != nil {
			return
		}
	}
}

// Runs handler under SidecarLocalSettings.RequestTimeout on the daemon's clock, reporting whether it timed out. The
// handler's context ends at the timeout, and a handler that does not return by then is left to finish on its own. The
// time it waits on a person, daemonPersonWait's, is outside the bound (QD-518; daemon_request_bound.go).
func (self *Daemon) runBounded(handler func(ctx context.Context) (any, error)) (any, error, bool) {
	ctx, cancel := context.WithCancel(self.ctx)
	defer cancel()
	timedOut := make(chan struct{})
	bound := newDaemonRequestBound(self.clock, self.settings.Local.RequestTimeout, func() {
		close(timedOut)
		cancel()
	})
	defer bound.end()
	ctx = WithHolderWait(withDaemonRequestBound(ctx, bound))
	type outcome struct {
		result any
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := handler(ctx)
		done <- outcome{result: result, err: err}
	}()
	select {
	case finished := <-done:
		return finished.result, finished.err, false
	case <-timedOut:
		return nil, nil, true
	}
}

// Runs a Long method's handler to its end, however long that takes. Its context ends once the session's caller is gone,
// ended closing, so work a person stopped stops on this device too. A Finishes method's has a nil ended, and runs on.
// Somebody waits for either's answer, as for any other call's (storage_holder_wait.go).
func (self *Daemon) runForSession(ended <-chan struct{}, handler func(ctx context.Context) (any, error)) (any, error, bool) {
	ctx, cancel := context.WithCancel(WithHolderWait(self.ctx))
	defer cancel()
	go func() {
		select {
		case <-ended:
			cancel()
		case <-ctx.Done():
		}
	}()
	result, err := handler(ctx)
	return result, err, false
}
