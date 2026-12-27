//go:build !ios_extension && !sidecar_http

// The page Worker's dial to a remote harness's overlay address (DESIGN-COMPUTE §7.10, Q-HARN-13; owner decision 794;
// HARN-M13-03), which M14's attach takes. An app reaches an overlay address through its bridge, which routes the whole
// device. A page routes nothing and serves no one, so it opens a window to one device and dials inside that window:
//
//	who      the caller names the device by its sidecar_id and its overlay address. The network's own rules, compiled
//	         here from the page's verified config (CompileBridgeState), must link that address to that device and to no
//	         other. So the policy decides: an address the rules link to nobody, or to another device, is refused, and
//	         every address is while the config is not known
//	what     TCP, on a port the settings allow: SSH's alone, by default. Other socket dials from a browser stay Later
//	window   a userspace stack, the egress's own (fetch_egress.go), over one link to the device's client. The host builds
//	         the link (PageOverlayLinks): its window client is a child of the page's own client, carries the
//	         WindowDelegation signed here, and holds every contract to the client key the device's binding names
//	signing  only for a device a window is open or opening to, and only while the newest rules still link it
//	         (bridge_sign.go's own rules)
//	ending   at each change of the config the rules are compiled again. A window whose device they no longer link to its
//	         address closes, with every connection in it. A window with no connection closes once it has been idle
//
// Nothing here listens, and nothing takes another route: a dial with no link is refused.
//
// Logs name no address, no device and no port (I-13). Safe for concurrent use: stateLock guards the windows and is
// never held across I/O.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Why an overlay dial was refused or failed.
var (
	// The network's rules do not let this device reach that device at that address, or the dial names none.
	ErrPageOverlayRefused = errors.New("page overlay dial refused")
	// The network's rules are not known yet, or no link can be built: nothing is dialed until they are.
	ErrPageOverlayUnavailable = errors.New("page overlay unavailable")
	// As many windows as settings allow are open, each with a connection.
	ErrPageOverlayBusy = errors.New("page overlay busy")
)

// Tunables of the page Worker's overlay dial.
type PageOverlaySettings struct {
	// The TCP ports a dial may name: 22, SSH's, the one port a remote harness answers attach on (§12.4).
	Ports []uint16
	// Whether a dial may name any port, as the services of an app and a page do (service_overlay_app.go): false. The
	// device that answers holds each port to the network's rules.
	EveryPort bool
	// The most windows open at once, one a device: 8. Must be positive.
	WindowMaxCount int
	// How long a window with no connection stays open for the next dial: 2 min. Must be positive.
	WindowIdleTimeout time.Duration
	// How long a window's link may take to be ready: 20 s, the egress's own. Must be positive.
	WindowOpenTimeout time.Duration
	// How long one dial may take inside an open window: 30 s. Must be positive.
	DialTimeout time.Duration
	// How long one fetch of a device's identity binding may take: 30 s, the bridge's. Must be positive.
	BindingFetchTimeout time.Duration
	// How long the client a binding named is kept after another replaced it, and how many are: 7 days and 16, the
	// bridge's (QD-161).
	BindingRetainTimeout time.Duration
	BindingMaxCount      int
	// How long the rules wait after a change of the config before they are compiled again: 100 ms, the bridge's, so a
	// run of entries is one compile. Must be positive.
	CompileDelay time.Duration
	// The longest a window delegation lives: 168 h, the longest a window client does (§7.4). Must be positive.
	WindowDelegationMaxLifetime time.Duration
	// The windows' stack and send bounds. Nil takes DefaultFetchSettings, the egress's.
	Window *FetchSettings
}

// The values in the settings' comments.
func DefaultPageOverlaySettings() *PageOverlaySettings {
	return &PageOverlaySettings{
		Ports:                       []uint16{22},
		WindowMaxCount:              8,
		WindowIdleTimeout:           2 * time.Minute,
		WindowOpenTimeout:           20 * time.Second,
		DialTimeout:                 30 * time.Second,
		BindingFetchTimeout:         30 * time.Second,
		BindingRetainTimeout:        7 * 24 * time.Hour,
		BindingMaxCount:             16,
		CompileDelay:                100 * time.Millisecond,
		WindowDelegationMaxLifetime: 168 * time.Hour,
		Window:                      DefaultFetchSettings(),
	}
}

// Refuses settings the overlay cannot run on.
func (self *PageOverlaySettings) validate() error {
	if len(self.Ports) == 0 || slices.Contains(self.Ports, 0) || self.WindowMaxCount <= 0 || self.BindingMaxCount <= 0 {
		return fmt.Errorf("%w: the overlay's ports or counts", ErrPageConnectArgs)
	}
	return errors.Join(
		checkPagePositive("WindowIdleTimeout", self.WindowIdleTimeout),
		checkPagePositive("WindowOpenTimeout", self.WindowOpenTimeout),
		checkPagePositive("DialTimeout", self.DialTimeout),
		checkPagePositive("BindingFetchTimeout", self.BindingFetchTimeout),
		checkPagePositive("BindingRetainTimeout", self.BindingRetainTimeout),
		checkPagePositive("CompileDelay", self.CompileDelay),
		checkPagePositive("WindowDelegationMaxLifetime", self.WindowDelegationMaxLifetime),
	)
}

// What a link is opened for, and what it asks of the overlay while it is open. Sign and Binding refuse once the window
// the link was opened for has ended.
type PageOverlayLinkArgs struct {
	NetworkId Id
	// This device, which the window clients sign as.
	SidecarId Id
	// This device's own client, whose children the link's window clients are.
	ClientId Id
	// The device the link reaches, as the network's rules name it: its client, its sidecar and the identity key its
	// SidecarAdmit pins.
	Link *bridge.BridgeRuleLink
	// Signs one window client's WindowDelegation for the link's device.
	Sign func(request *BridgeDelegationRequest) ([]byte, error)
	// The device's identity binding as api answers it, which the link verifies against the identity key the rules pin.
	Binding func(ctx context.Context, clientId Id) ([]byte, error)
	// A generator of window clients to targetClientId alone, each minted through the Sidecar's api under its running
	// client generation, and connecting on C4's carrier as the generation does. settings is the link's own; nil takes
	// connect's defaults.
	NewGenerator func(ctx context.Context, targetClientId connect.Id, settings *connect.ApiMultiClientGeneratorSettings) connect.MultiClientGenerator
}

// The client generation an overlay window is opened under.
type pageOverlayGeneration struct {
	// Ends with the generation.
	ctx      context.Context
	clientId Id
	// See PageOverlayLinkArgs.NewGenerator.
	newGenerator func(ctx context.Context, targetClientId connect.Id, settings *connect.ApiMultiClientGeneratorSettings) connect.MultiClientGenerator
}

// Builds the links overlay windows leave by: sdk's connect_js.go over the bridge's dedicated link, or a test's.
// Implementations are safe for concurrent use.
type PageOverlayLinks interface {
	// A link to args' device, which must return promptly and name the device's client as its exit once it can carry a
	// packet. Everything it starts ends with ctx or the link's Close.
	OpenLink(ctx context.Context, args *PageOverlayLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error)
}

// What the overlay reads of its network. Implementations are safe for concurrent use.
type pageOverlayNetwork interface {
	// This device's identity, nil before enrollment.
	Identity() *SidecarIdentity
	// The running client generation, or why there is none.
	Generation() (*pageOverlayGeneration, error)
	// The network's rules for this device at its newest verified state, with the binding of sidecarId fetched and
	// verified first, so an address of its is linked to its current client. A zero sidecarId fetches none.
	Compile(ctx context.Context, sidecarId Id) (*BridgeCompiled, error)
	// The identity binding api answers for clientId, which must be sidecarId's.
	Binding(ctx context.Context, sidecarId Id, clientId Id) ([]byte, error)
	// Signs a body with this device's identity key.
	Sign(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error)
	// Calls changed, which must not block, at each change of the standing config from now on, its end included; the
	// answer removes it. An error while no config stands.
	AddChangeCallback(changed func()) (func(), error)
}

// The page Worker's overlay dial (the file's comment).
type PageOverlay struct {
	ctx      context.Context
	cancel   context.CancelFunc
	sidecar  *Sidecar
	network  pageOverlayNetwork
	links    PageOverlayLinks
	settings *PageOverlaySettings
	clock    Clock
	log      Logger
	// opens each window's stack over its link, as a session of the egress does; it opens no session
	egress *SidecarEgress
	// wakes watch at a change of the config; capacity one, so a change coalesces with one waiting
	changed   chan struct{}
	watchDone chan struct{}

	// every window's opening and closing, which close joins
	workers sync.WaitGroup
	// the windows open or opening, and the checks of them against the rules finished: what a test waits on, with no sleep
	openCount  *MonitorValue[int]
	checkCount *MonitorValue[uint64]

	stateLock sync.Mutex
	// by device, the windows open or opening
	windows map[Id]*pageOverlayWindow
	closed  bool
}

// One window to one device.
type pageOverlayWindow struct {
	overlay   *PageOverlay
	sidecarId Id
	address   netip.Addr
	// the device's client and identity key as the rules linked them when the window opened
	link *bridge.BridgeRuleLink
	// ends with the window
	ctx    context.Context
	cancel context.CancelFunc
	// closes once the window is open or has failed, err then read
	opened chan struct{}

	// set before opened closes
	window *sidecarEgressWindow
	err    error

	// under the overlay's stateLock
	connectionCount int
	// waiting dials hold a window open as connections do
	dialCount int
	ended     bool
	stopIdle  func() bool
}

// An overlay on running over network and links, its watch started; it ends with ctx or its close.
func newPageOverlay(ctx context.Context, running *Sidecar, network pageOverlayNetwork, links PageOverlayLinks, settings *PageOverlaySettings) (*PageOverlay, error) {
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &PageOverlay{
		ctx:        cancelCtx,
		cancel:     cancel,
		sidecar:    running,
		network:    network,
		links:      links,
		settings:   settings,
		clock:      running.clock,
		log:        running.log,
		changed:    make(chan struct{}, 1),
		watchDone:  make(chan struct{}),
		openCount:  NewMonitorValue(0),
		checkCount: NewMonitorValue[uint64](0),
		windows:    map[Id]*pageOverlayWindow{},
	}
	windowSettings := settings.Window
	if windowSettings == nil {
		windowSettings = DefaultFetchSettings()
	}
	copied := *windowSettings
	copied.EgressWindowOpenTimeout = settings.WindowOpenTimeout
	egress, err := NewSidecarEgress(&SidecarEgressArgs{
		Ctx:      cancelCtx,
		Settings: &copied,
		// the overlay opens windows alone, never a session, so neither is asked
		Links:   pageOverlayNoLinks{},
		Network: pageOverlayNoNetwork{},
		Clock:   running.clock,
		Log:     running.log,
	})
	if err != nil {
		cancel()
		return nil, err
	}
	self.egress = egress
	go self.watch()
	return self, nil
}

// Wakes watch. Never blocks.
func (self *PageOverlay) wakeWatch() {
	select {
	case self.changed <- struct{}{}:
	default:
	}
}

// The overlay's inner egress opens no session, so it takes no auto link.
type pageOverlayNoLinks struct{}

// See SidecarEgressLinks: refuses.
func (self pageOverlayNoLinks) OpenLink(ctx context.Context, args *SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	return nil, ErrPageOverlayUnavailable
}

// The overlay's inner egress opens no session, so it reads no network.
type pageOverlayNoNetwork struct{}

// See SidecarEgressNetwork: unknown.
func (self pageOverlayNoNetwork) Prefixes(ctx context.Context) ([]netip.Prefix, error) {
	return nil, ErrPageOverlayUnavailable
}

// See SidecarEgressNetwork: unknown.
func (self pageOverlayNoNetwork) PrivateSuffixes(ctx context.Context) ([]string, error) {
	return nil, ErrPageOverlayUnavailable
}

// A TCP connection to the device sidecarId at its overlay address, through a window of its own. network must be tcp or
// tcp4, the address the one the network's rules link to that device, and the port one settings allow. The connection
// ends with its window: when the rules stop linking the device, or the overlay closes.
func (self *PageOverlay) DialContext(ctx context.Context, network string, sidecarId Id, address netip.AddrPort) (net.Conn, error) {
	switch {
	case network != "tcp" && network != "tcp4":
		return nil, fmt.Errorf("%w: a network that is not tcp", ErrPageOverlayRefused)
	case sidecarId == (Id{}):
		return nil, fmt.Errorf("%w: no device", ErrPageOverlayRefused)
	case !address.IsValid() || !address.Addr().Is4():
		return nil, fmt.Errorf("%w: no overlay address", ErrPageOverlayRefused)
	case address.Port() == 0, !self.settings.EveryPort && !slices.Contains(self.settings.Ports, address.Port()):
		return nil, fmt.Errorf("%w: a port the overlay does not dial", ErrPageOverlayRefused)
	}
	window, err := self.hold(ctx, sidecarId, address.Addr())
	if err != nil {
		return nil, err
	}
	connection, err := window.dial(ctx, address.Port())
	if err != nil {
		self.release(window, false)
		return nil, err
	}
	return connection, nil
}

// The window to sidecarId at address, opened or opening, held for one dial. A window open to another address of the
// device's, or whose device the rules no longer link, is not taken.
func (self *PageOverlay) hold(ctx context.Context, sidecarId Id, address netip.Addr) (*pageOverlayWindow, error) {
	if self.links == nil {
		return nil, fmt.Errorf("%w: no link to dial by", ErrPageOverlayUnavailable)
	}
	identity := self.network.Identity()
	if identity == nil {
		return nil, fmt.Errorf("%w: no identity", ErrPageOverlayUnavailable)
	}
	if sidecarId == identity.SidecarId {
		return nil, fmt.Errorf("%w: this device itself", ErrPageOverlayRefused)
	}
	generation, err := self.network.Generation()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPageOverlayUnavailable, err)
	}
	// the rules judge every dial, one into an open window too
	compiled, err := self.network.Compile(ctx, sidecarId)
	if err != nil {
		if errors.Is(err, ErrPageOverlayRefused) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrPageOverlayUnavailable, err)
	}
	link, err := self.authorizedLink(compiled, sidecarId, address)
	if err != nil {
		return nil, err
	}
	window, opens, err := func() (*pageOverlayWindow, bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, false, fmt.Errorf("%w: the overlay has closed", ErrPageOverlayUnavailable)
		}
		if window := self.windows[sidecarId]; window != nil {
			if window.address == address && pageOverlaySameLink(window.link, link) {
				window.holdWithLock()
				return window, false, nil
			}
			// the device moved to another client or address: what stood is another window's
			self.endWithLock(window)
		}
		if self.settings.WindowMaxCount <= len(self.windows) && !self.endIdleWithLock() {
			return nil, false, ErrPageOverlayBusy
		}
		windowCtx, cancel := context.WithCancel(self.ctx)
		window := &pageOverlayWindow{
			overlay:   self,
			sidecarId: sidecarId,
			address:   address,
			link:      link,
			ctx:       windowCtx,
			cancel:    cancel,
			opened:    make(chan struct{}),
		}
		window.holdWithLock()
		self.windows[sidecarId] = window
		self.openCount.Set(len(self.windows))
		// counted while the overlay is open, so close never waits beside a count that starts after it
		self.workers.Add(1)
		return window, true, nil
	}()
	if err != nil {
		return nil, err
	}
	if opens {
		go func() {
			defer self.workers.Done()
			self.open(window, identity, generation)
		}()
	}
	select {
	case <-window.opened:
	case <-ctx.Done():
		self.release(window, false)
		return nil, ctx.Err()
	}
	if window.err != nil {
		self.release(window, false)
		return nil, window.err
	}
	return window, nil
}

// Opens window's link and stack under generation, then lets its dials in. Runs once a window, which ends with the
// generation.
func (self *PageOverlay) open(window *pageOverlayWindow, identity *SidecarIdentity, generation *pageOverlayGeneration) {
	defer close(window.opened)
	stopWithGeneration := context.AfterFunc(generation.ctx, func() {
		self.end(window)
	})
	context.AfterFunc(window.ctx, func() {
		stopWithGeneration()
	})
	removeChange, err := self.network.AddChangeCallback(self.wakeWatch)
	if err != nil {
		window.err = fmt.Errorf("%w: %w", ErrPageOverlayUnavailable, err)
		self.end(window)
		return
	}
	context.AfterFunc(window.ctx, removeChange)
	// a change between the rules that let this window open and the line above is read once more
	self.wakeWatch()
	args := &PageOverlayLinkArgs{
		NetworkId: identity.NetworkId,
		SidecarId: identity.SidecarId,
		ClientId:  generation.clientId,
		Link:      proto.Clone(window.link).(*bridge.BridgeRuleLink),
		Sign: func(request *BridgeDelegationRequest) ([]byte, error) {
			return self.sign(window, request)
		},
		Binding: func(ctx context.Context, clientId Id) ([]byte, error) {
			if window.ctx.Err() != nil {
				return nil, fmt.Errorf("%w: the window has ended", ErrPageOverlayUnavailable)
			}
			return self.network.Binding(ctx, window.sidecarId, clientId)
		},
		NewGenerator: generation.newGenerator,
	}
	opened, err := self.egress.openWindow(window.ctx, func(windowCtx context.Context, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
		return self.links.OpenLink(windowCtx, args, receive)
	})
	if err != nil {
		window.err = fmt.Errorf("%w: %w", ErrPageOverlayUnavailable, err)
		self.log.Infof("[page]an overlay window did not open (%s)", SidecarEgressCodeOf(err))
		self.end(window)
		return
	}
	window.window = opened
	// a window that ended while it opened closes what opened
	if window.ctx.Err() != nil {
		opened.close()
		window.err = fmt.Errorf("%w: the window ended as it opened", ErrPageOverlayUnavailable)
		return
	}
	self.workers.Add(1)
	context.AfterFunc(window.ctx, func() {
		defer self.workers.Done()
		opened.close()
	})
}

// Signs one window client's delegation for window's device: the window must stand, the request be for its device, and
// the newest rules still link it.
func (self *PageOverlay) sign(window *pageOverlayWindow, request *BridgeDelegationRequest) ([]byte, error) {
	if window.ctx.Err() != nil {
		return nil, fmt.Errorf("%w: the window has ended", ErrBridgeDelegationRefused)
	}
	if request == nil || request.TargetSidecarId != window.sidecarId || request.ShareId != (Id{}) {
		return nil, fmt.Errorf("%w: another device than the window's", ErrBridgeDelegationRefused)
	}
	identity := self.network.Identity()
	compiled, err := self.network.Compile(window.ctx, Id{})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeDelegationRefused, err)
	}
	if link, err := self.authorizedLink(compiled, window.sidecarId, window.address); err != nil || !pageOverlaySameLink(link, window.link) {
		return nil, fmt.Errorf("%w: the rules no longer link the device", ErrBridgeDelegationRefused)
	}
	if private, ok := self.network.(privateHarnessOverlay); ok && private.dedicatedTarget() == window.sidecarId {
		// Only this preauthorized, exact private window can request
		// delegation. The public signer never sees a new LinkTarget.
		selected := *compiled
		selected.LinkTargets = []Id{window.sidecarId}
		compiled = &selected
	}
	return bridgeSignWindowDelegation(request, identity, compiled, self.settings.WindowDelegationMaxLifetime, self.clock.Now(), self.network.Sign, nil)
}

// Holds every open window to the rules at each change of the config, until the overlay ends.
func (self *PageOverlay) watch() {
	defer close(self.watchDone)
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-self.changed:
		}
		// a run of entries is one compile
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(self.settings.CompileDelay):
		}
		self.holdWindowsToRules()
		self.checkCount.Update(func(count uint64) uint64 {
			return count + 1
		})
	}
}

// Ends each window whose device the rules at the newest state no longer link to its address, with its client and key,
// and every window while the rules are not known.
func (self *PageOverlay) holdWindowsToRules() {
	windows := func() []*pageOverlayWindow {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		windows := make([]*pageOverlayWindow, 0, len(self.windows))
		for _, window := range self.windows {
			windows = append(windows, window)
		}
		return windows
	}()
	if len(windows) == 0 {
		return
	}
	compiled, err := self.network.Compile(self.ctx, Id{})
	for _, window := range windows {
		stands := false
		if err == nil {
			link, linkErr := self.authorizedLink(compiled, window.sidecarId, window.address)
			stands = linkErr == nil && pageOverlaySameLink(link, window.link)
		}
		if !stands {
			self.log.Infof("[page]an overlay window ended: the network's rules no longer link it")
			self.end(window)
		}
	}
}

// Takes the window for one dial or connection.
func (self *pageOverlayWindow) holdWithLock() {
	self.dialCount += 1
	if self.stopIdle != nil {
		self.stopIdle()
		self.stopIdle = nil
	}
}

// Gives a dial back, or once connected turns it into a connection; a window left with neither starts its idle wait.
func (self *PageOverlay) release(window *pageOverlayWindow, connected bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	window.dialCount -= 1
	if connected {
		window.connectionCount += 1
	}
	self.idleWithLock(window)
}

// Gives a connection back.
func (self *PageOverlay) disconnected(window *pageOverlayWindow) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	window.connectionCount -= 1
	self.idleWithLock(window)
}

// Starts window's idle wait once nothing holds it.
func (self *PageOverlay) idleWithLock(window *pageOverlayWindow) {
	if window.ended || 0 < window.dialCount || 0 < window.connectionCount || window.stopIdle != nil {
		return
	}
	window.stopIdle = self.clock.AfterFunc(self.settings.WindowIdleTimeout, func() {
		idle := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return window.dialCount == 0 && window.connectionCount == 0
		}()
		if idle {
			self.end(window)
		}
	})
}

// Ends one idle window to make room, if there is one: false where every window holds a dial or a connection.
func (self *PageOverlay) endIdleWithLock() bool {
	for _, window := range self.windows {
		if window.dialCount == 0 && window.connectionCount == 0 {
			self.endWithLock(window)
			return true
		}
	}
	return false
}

// Ends window: its stack and link close, and with them every connection in it. Safe to call again.
func (self *PageOverlay) end(window *pageOverlayWindow) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.endWithLock(window)
}

// Ends window. The stack closes on a goroutine of the window's context, never under this lock.
func (self *PageOverlay) endWithLock(window *pageOverlayWindow) {
	if window.ended {
		return
	}
	window.ended = true
	if window.stopIdle != nil {
		window.stopIdle()
		window.stopIdle = nil
	}
	if self.windows[window.sidecarId] == window {
		delete(self.windows, window.sidecarId)
		self.openCount.Set(len(self.windows))
	}
	window.cancel()
}

// Ends the overlay: every window, open or opening, and the watch, joined.
func (self *PageOverlay) close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		for _, window := range self.windows {
			window.ended = true
			if window.stopIdle != nil {
				window.stopIdle()
			}
			window.cancel()
		}
		self.windows = map[Id]*pageOverlayWindow{}
		self.openCount.Set(0)
	}()
	self.cancel()
	self.egress.Close()
	<-self.watchDone
	self.workers.Wait()
}

// Dials the window's device on port through its stack, within DialTimeout. A link that names another client than the
// one the window opened to ends the window, since one window reaches one device.
func (self *pageOverlayWindow) dial(ctx context.Context, port uint16) (net.Conn, error) {
	overlay := self.overlay
	if clientId, _, known, _ := self.window.link.Exit(); known && clientId != self.window.clientId {
		overlay.end(self)
		return nil, fmt.Errorf("%w: the window's link names another client", ErrPageOverlayUnavailable)
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var timedOut atomic.Bool
	stop := overlay.clock.AfterFunc(overlay.settings.DialTimeout, func() {
		timedOut.Store(true)
		cancel()
	})
	defer stop()
	stopWindow := context.AfterFunc(self.ctx, cancel)
	defer stopWindow()
	target := net.JoinHostPort(self.address.String(), strconv.Itoa(int(port)))
	connection, err := self.window.tun.DialResolvedContext(dialCtx, "tcp", target, []netip.Addr{self.address})
	if err != nil {
		switch {
		case self.ctx.Err() != nil:
			return nil, fmt.Errorf("%w: the window ended", ErrPageOverlayUnavailable)
		case timedOut.Load() && ctx.Err() == nil:
			return nil, fmt.Errorf("%w: the device did not answer within %s", ErrPageOverlayUnavailable, overlay.settings.DialTimeout)
		case ctx.Err() != nil:
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: the dial failed through the window: %w", ErrPageOverlayUnavailable, err)
	}
	overlay.release(self, true)
	return &pageOverlayConn{Conn: connection, window: self}, nil
}

// One connection of a window, which holds it open until the connection closes.
type pageOverlayConn struct {
	net.Conn
	window    *pageOverlayWindow
	closeOnce sync.Once
}

// Ends the connection and gives its window back.
func (self *pageOverlayConn) Close() error {
	err := self.Conn.Close()
	self.closeOnce.Do(func() {
		self.window.overlay.disconnected(self.window)
	})
	return err
}

// The link the rules give sidecarId's own overlay address: the entry that names the address whole, linked to that
// device alone, by no route and no share, and not draining. Refused for anything else, so a subnet a device routes, an
// address another device holds and one nobody holds are each refused.
func pageOverlayLink(compiled *BridgeCompiled, sidecarId Id, address netip.Addr) (*bridge.BridgeRuleLink, error) {
	if compiled == nil || compiled.State == nil {
		return nil, fmt.Errorf("%w: no compiled rules", ErrPageOverlayUnavailable)
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(compiled.State.GetRules(), rules); err != nil {
		return nil, fmt.Errorf("%w: rules that do not read", ErrPageOverlayUnavailable)
	}
	octets := address.As4()
	want := uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
	for _, entry := range rules.GetEntries() {
		prefix := entry.GetPrefix()
		if prefix.GetAddress() != want || prefix.GetLength() != 32 {
			continue
		}
		links := entry.GetLinks()
		if entry.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK || len(links) == 0 {
			return nil, fmt.Errorf("%w: an address the rules give no link", ErrPageOverlayRefused)
		}
		for _, link := range links {
			if !bytes.Equal(link.GetTargetSidecarId(), sidecarId.Bytes()) || 0 < len(link.GetRuleId()) || 0 < len(link.GetShareId()) ||
				link.GetDrainingSince() != 0 {
				return nil, fmt.Errorf("%w: an address the rules give another device", ErrPageOverlayRefused)
			}
		}
		return links[0], nil
	}
	return nil, fmt.Errorf("%w: an address the rules hold no entry of", ErrPageOverlayRefused)
}

// Whether two links reach the same device: its client, its sidecar, its identity key and an app host's pinned key.
func pageOverlaySameLink(one *bridge.BridgeRuleLink, other *bridge.BridgeRuleLink) bool {
	return bytes.Equal(one.GetTargetClientId(), other.GetTargetClientId()) &&
		bytes.Equal(one.GetTargetSidecarId(), other.GetTargetSidecarId()) &&
		bytes.Equal(one.GetTargetIdentityKeySha256(), other.GetTargetIdentityKeySha256()) &&
		bytes.Equal(one.GetTargetClientPublicKey(), other.GetTargetClientPublicKey())
}

// The overlay's network over a page Worker's Sidecar: the rules compiled from its config follower's newest state, with
// the bindings fetched from the Sidecar's api and verified under the identity key the config admits.
type pageOverlaySidecarNetwork struct {
	dedicated bool
	app       bool
	sidecar   *Sidecar
	settings  *PageOverlaySettings
	bindings  *BridgeBindingCache

	stateLock sync.Mutex
	// the newest compile, and what it was compiled from
	compiled        *BridgeCompiled
	compiledState   *ConfigState
	compiledVersion uint64
	compiledPaired  *BridgeCompileLocal
	// the block the last compile held, and the record it came from (QD-1205)
	block       *bridge.BridgeBlock
	blockRecord []byte
}

// running's network as an overlay on settings reads it.
func newPageOverlaySidecarNetwork(running *Sidecar, settings *PageOverlaySettings) *pageOverlaySidecarNetwork {
	return &pageOverlaySidecarNetwork{
		sidecar:  running,
		settings: settings,
		bindings: NewBridgeBindingCache(settings.BindingRetainTimeout, settings.BindingMaxCount),
	}
}

// See pageOverlayNetwork.
func (self *pageOverlaySidecarNetwork) Identity() *SidecarIdentity {
	return self.sidecar.currentIdentity()
}

// What an overlay's window clients are minted with: identifiers.
const (
	pageOverlayDeviceSpec        = "ur-page-overlay"
	pageOverlayDeviceDescription = "ur page overlay"
)

// See pageOverlayNetwork: the generation the egress mints under (fetch_egress_connect.go), whose strategy carries C4's
// carrier.
func (self *pageOverlaySidecarNetwork) Generation() (*pageOverlayGeneration, error) {
	generation, err := self.sidecar.egressGeneration()
	if err != nil {
		return nil, err
	}
	spec, description := pageOverlayDeviceSpec, pageOverlayDeviceDescription
	if self.app {
		spec, description = "ur-app-overlay", "ur app overlay"
	}
	return &pageOverlayGeneration{
		ctx:      generation.ctx,
		clientId: generation.clientId,
		newGenerator: func(ctx context.Context, targetClientId connect.Id, settings *connect.ApiMultiClientGeneratorSettings) connect.MultiClientGenerator {
			if settings == nil {
				settings = connect.DefaultApiMultiClientGeneratorSettings()
			}
			copied := *settings
			copied.ClientCredentials = &pageOverlayCredentials{api: generation.api}
			sourceClientId := connect.Id(generation.clientId)
			return connect.NewApiMultiClientGenerator(
				ctx,
				[]*connect.ProviderSpec{{ClientId: &targetClientId}},
				generation.strategy,
				nil,
				generation.apiUrl,
				generation.byJwt,
				generation.platformUrl,
				description,
				spec,
				Version,
				&sourceClientId,
				func() *connect.ClientSettings {
					return connect.NewOperatorClientSettings(nil, generation.apiUrl, generation.strategy)
				},
				&copied,
			)
		},
	}, nil
}

// connect's mint and removal for an overlay's window clients, through the Sidecar's api, which signs the DPoP proof
// POST /network/auth-client needs. Each declares no egress, as a bridge's window client does: it reaches this network's
// own devices and no public exit. An answer that does not confirm admin_refused and strict_exp is refused.
type pageOverlayCredentials struct {
	api *SidecarApi
}

var _ connect.NetworkClientCredentials = (*pageOverlayCredentials)(nil)

// See connect.NetworkClientCredentials.
func (self *pageOverlayCredentials) AuthNetworkClient(ctx context.Context, args *connect.AuthNetworkClientArgs) (*connect.AuthNetworkClientResult, error) {
	sidecarArgs := &SidecarAuthClientArgs{Description: args.Description, DeviceSpec: args.DeviceSpec, DeclaresNoEgress: true}
	if args.ClientId != nil {
		clientId := Id(*args.ClientId)
		sidecarArgs.ClientId = &clientId
	}
	if args.SourceClientId != nil {
		sourceClientId := Id(*args.SourceClientId)
		sidecarArgs.SourceClientId = &sourceClientId
	}
	result, err := self.api.AuthClient(ctx, sidecarArgs)
	if err != nil {
		apiError := &SidecarApiError{}
		if errors.As(err, &apiError) && apiError.Status == 200 {
			switch apiError.Code {
			case "client_limit_exceeded":
				return &connect.AuthNetworkClientResult{Error: &connect.AuthNetworkClientError{ClientLimitExceeded: true, Message: apiError.Code}}, nil
			case "upgrade_required":
				return &connect.AuthNetworkClientResult{Error: &connect.AuthNetworkClientError{UpgradeRequired: true, Message: apiError.Code}}, nil
			}
		}
		return nil, err
	}
	if !result.AdminRefused || !result.StrictExp {
		return nil, errors.New("page overlay: a window client api did not mark admin_refused and strict_exp")
	}
	return &connect.AuthNetworkClientResult{ByClientJwt: result.ByClientJwt}, nil
}

// See connect.NetworkClientCredentials.
func (self *pageOverlayCredentials) RemoveNetworkClient(ctx context.Context, args *connect.RemoveNetworkClientArgs) (*connect.RemoveNetworkClientResult, error) {
	if err := self.api.RemoveClient(ctx, Id(args.ClientId)); err != nil {
		return nil, err
	}
	return &connect.RemoveNetworkClientResult{}, nil
}

// See pageOverlayNetwork: CompileBridgeState at the standing follower's newest state, kept while neither the state nor
// the bindings change.
func (self *pageOverlaySidecarNetwork) Compile(ctx context.Context, sidecarId Id) (*BridgeCompiled, error) {
	identity := self.sidecar.currentIdentity()
	follower := self.sidecar.ConfigFollower()
	if identity == nil || follower == nil {
		return nil, errors.New("no config follower")
	}
	client := follower.Client()
	if client == nil {
		return nil, errors.New("the config follower does not stand")
	}
	state := client.State()
	if state == nil || client.Fork() != nil {
		return nil, errors.New("the config holds no state to judge by")
	}
	if sidecarId != (Id{}) {
		if err := self.fetchBinding(ctx, state, sidecarId); err != nil {
			return nil, err
		}
	}
	paired, err := self.pairedLocal(ctx, state, sidecarId)
	if err != nil {
		return nil, err
	}
	version := self.bindings.Version()
	held := func() *BridgeCompiled {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.compiledState == state && self.compiledVersion == version && samePageOverlayPaired(self.compiledPaired, paired) {
			return self.compiled
		}
		return nil
	}()
	if held != nil {
		return held, nil
	}
	base := state.Base()
	heads := follower.Heads()
	if base == nil || heads == nil {
		return nil, errors.New("the config holds no base whose head is read")
	}
	head, err := heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	view, err := NewBridgeConfigView(state, head, follower.AclLocal(), follower.RepoKeyAt, nil)
	if err != nil {
		return nil, err
	}
	block, blockRecord := func() (*bridge.BridgeBlock, []byte) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.block, self.blockRecord
	}()
	compiled, err := CompileBridgeState(view, &BridgeCompileLocal{
		SidecarId:           identity.SidecarId,
		DedicatedHarness:    self.dedicated,
		Bindings:            self.bindings.Snapshot(),
		PreviousBlock:       block,
		PreviousBlockRecord: blockRecord,

		Community:             paired.Community,
		StorageModeUnverified: paired.StorageModeUnverified,
		PairedPeers:           paired.PairedPeers,
		RefusedPairedPeers:    paired.RefusedPairedPeers,
	}, nil)
	if err != nil {
		return nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.compiled, self.compiledState, self.compiledVersion, self.compiledPaired = compiled, state, version, paired
		self.block, self.blockRecord = compiled.Block, compiled.BlockRecord
	}()
	return compiled, nil
}

// The devices this island is paired with as this compile routes them (D-ACL-29; §17.4's Community addresses): the
// paired half of the local facts, as the bridge compiles it, over the reach each answered last. sidecarId, where it is
// one of them with no answer yet, is asked now, within BindingFetchTimeout, and its refusal is the compile's.
func (self *pageOverlaySidecarNetwork) pairedLocal(ctx context.Context, state *ConfigState, sidecarId Id) (*BridgeCompileLocal, error) {
	local := &BridgeCompileLocal{}
	if sidecarId != (Id{}) && configRowPaired(state.SidecarRow(sidecarId)) && self.sidecar.PairedBridgeStorageMode() == StorageModeIsland &&
		self.sidecar.lastIslandPairReach(sidecarId) == nil {
		askCtx, cancel := context.WithTimeout(ctx, self.settings.BindingFetchTimeout)
		defer cancel()
		if _, err := self.sidecar.IslandPairReach(askCtx, sidecarId); err != nil {
			return nil, fmt.Errorf("%w: a paired device that does not answer: %w", ErrPageOverlayRefused, err)
		}
	}
	bridgePairedLocal(self.sidecar, func() []*BridgePairedPeer {
		answers := []*BridgePairedPeer{}
		for _, peerId := range bridgePairedSidecars(state) {
			if answer := BridgePairedPeerOf(peerId, self.sidecar.lastIslandPairReach(peerId)); answer != nil {
				answers = append(answers, answer)
			}
		}
		return answers
	}, state, local)
	return local, nil
}

// Whether two compiles take the paired devices alike.
func samePageOverlayPaired(a, b *BridgeCompileLocal) bool {
	return a != nil && b != nil && a.Community == b.Community && a.StorageModeUnverified == b.StorageModeUnverified &&
		slices.EqualFunc(a.PairedPeers, b.PairedPeers, sameBridgePairedPeer) && slices.Equal(a.RefusedPairedPeers, b.RefusedPairedPeers)
}

// Fetches sidecarId's binding and keeps it once it verifies under the identity key state admits: the device's current
// client. A device the state does not admit has none.
func (self *pageOverlaySidecarNetwork) fetchBinding(ctx context.Context, state *ConfigState, sidecarId Id) error {
	identityKey := state.IdentityKey(sidecarId)
	if len(identityKey) == 0 {
		return fmt.Errorf("%w: a device the config does not admit", ErrPageOverlayRefused)
	}
	fetchCtx, cancel := context.WithTimeout(ctx, self.settings.BindingFetchTimeout)
	defer cancel()
	record, err := self.sidecar.sidecarApi.GetIdentity(fetchCtx, sidecarId, 0)
	if err != nil {
		return err
	}
	binding, err := VerifyBridgeBinding(record.Binding, state.NetworkId(), sidecarId, identityKey)
	if err != nil {
		return err
	}
	self.bindings.Record(binding, self.sidecar.clock.Now())
	return nil
}

// See pageOverlayNetwork.
func (self *pageOverlaySidecarNetwork) Binding(ctx context.Context, sidecarId Id, clientId Id) ([]byte, error) {
	record, err := self.sidecar.sidecarApi.GetIdentityByClient(ctx, clientId)
	if err != nil {
		return nil, err
	}
	if record.SidecarId != sidecarId {
		return nil, fmt.Errorf("%w: api names another device for the client", ErrPageOverlayRefused)
	}
	return record.Binding, nil
}

// See pageOverlayNetwork.
func (self *pageOverlaySidecarNetwork) Sign(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	return self.sidecar.Sign(purpose, signedType, body, nil)
}

// See pageOverlayNetwork: each entry the standing follower applies, and the follower's end.
func (self *pageOverlaySidecarNetwork) AddChangeCallback(changed func()) (func(), error) {
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return nil, errors.New("no config follower")
	}
	client := follower.Client()
	if client == nil {
		return nil, errors.New("the config follower does not stand")
	}
	removeEntry := client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		changed()
	})
	ctx, cancel := context.WithCancel(self.sidecar.ctx)
	go func() {
		for {
			// subscribed right before the read, as MonitorValue pairs them
			state, update := follower.state.Get()
			if state != SidecarConfigFollowerStanding {
				changed()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-update:
			}
		}
	}()
	return func() {
		cancel()
		removeEntry()
	}, nil
}

// Only the in-process SSH admission can supply this private capability.
// A regular PageOverlay.DialContext and the public delegation service
// always consult the ordinary address and link tables.
type privateHarnessOverlay interface {
	dedicatedTarget() Id
}

// Select exactly one policy table. A missing private receipt cannot
// become an ordinary device dial.
func (self *PageOverlay) authorizedLink(compiled *BridgeCompiled, target Id, address netip.Addr) (*bridge.BridgeRuleLink, error) {
	if private, ok := self.network.(privateHarnessOverlay); ok && private.dedicatedTarget() != (Id{}) {
		endpoint, link, err := dedicatedHarnessRoute(compiled, target)
		if err != nil || target != private.dedicatedTarget() || endpoint.Addr() != address {
			return nil, ErrPageOverlayRefused
		}
		return link, nil
	}
	return pageOverlayLink(compiled, target, address)
}

// Interpret the current signed private /32 only. A forwarding host,
// ordinary route, ambiguous link or absent role supplies no evidence.
func dedicatedHarnessRoute(compiled *BridgeCompiled, target Id) (netip.AddrPort, *bridge.BridgeRuleLink, error) {
	var address netip.AddrPort
	var link *bridge.BridgeRuleLink
	rules := &bridge.BridgeRules{}
	if target == (Id{}) || compiled == nil || compiled.State == nil || proto.Unmarshal(compiled.State.GetRules(), rules) != nil ||
		len(rules.GetHarnessCallers()) != 0 || rules.GetBlock().GetLength() != 16 {
		return address, nil, ErrPageOverlayRefused
	}
	for _, entry := range rules.GetHarnessTargets() {
		if len(entry.GetLinks()) != 1 {
			return netip.AddrPort{}, nil, ErrPageOverlayRefused
		}
		item := entry.GetLinks()[0]
		if !bytes.Equal(item.GetTargetSidecarId(), target[:]) {
			continue
		}
		raw := entry.GetPrefix().GetAddress()
		host := netip.AddrFrom4([4]byte{byte(raw >> 24), byte(raw >> 16), byte(raw >> 8), byte(raw)})
		expected := &bridge.BridgeRuleLink{TargetSidecarId: target.Bytes(), TargetClientId: item.GetTargetClientId(), TargetIdentityKeySha256: item.GetTargetIdentityKeySha256(), Weight: 1}
		if link != nil || entry.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK || entry.GetPrefix().GetLength() != 32 ||
			!host.IsGlobalUnicast() || raw&0xffff0000 != rules.GetBlock().GetAddress() || raw&0xffff < 256 || raw&0x8000 != 0 || byte(raw) == 0 || byte(raw) == 255 ||
			len(item.GetTargetClientId()) != len(Id{}) || Id(item.GetTargetClientId()) == (Id{}) || len(item.GetTargetIdentityKeySha256()) != bridge.SigningKeyHashSize ||
			[bridge.SigningKeyHashSize]byte(item.GetTargetIdentityKeySha256()) == ([bridge.SigningKeyHashSize]byte{}) ||
			!proto.Equal(item, expected) || slices.Contains(rules.GetAddresses(), raw) {
			return netip.AddrPort{}, nil, ErrPageOverlayRefused
		}
		// Only an otherwise unassigned address can be a private target.
		unassigned := false
		for _, ordinary := range rules.GetEntries() {
			prefix, err := bridgePrefixOf(ordinary.GetPrefix())
			if err != nil {
				return netip.AddrPort{}, nil, ErrPageOverlayRefused
			}
			if !prefix.containsAddress(raw) {
				continue
			}
			if ordinary.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_UNASSIGNED || len(ordinary.GetLinks()) != 0 {
				return netip.AddrPort{}, nil, ErrPageOverlayRefused
			}
			unassigned = true
		}
		if !unassigned {
			return netip.AddrPort{}, nil, ErrPageOverlayRefused
		}
		address, link = netip.AddrPortFrom(host, bridgeHarnessPort), item
	}
	if link == nil {
		return netip.AddrPort{}, nil, ErrPageOverlayRefused
	}
	return address, link, nil
}
