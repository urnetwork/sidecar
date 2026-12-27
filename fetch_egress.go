//go:build !ios_extension && !sidecar_http

// The sidecar's egress (DESIGN-COMPUTE §22.4's Path, Address checks and Ports rows; R-FETCH-3, R-FETCH-5, D-FETCH-2,
// D-FETCH-4, IC-2, IC-7, IC-16, CF-14; Q-FETCH-2; FETCH-M13-01): the daemon's and the sdk's own way out through
// URnetwork's network, which web fetch, web search (§21.5), calendars (§23.7), connected services (§25.8) and the
// direct inference path (§6.6) dial through.
//
//	session    SidecarEgress.Session opens one window and keeps it for its life, so a request and its retries leave by
//	           one exit. A caller may pin the exit by its provider client id, exclude exits, or avoid one (Avoid, or
//	           Fresh for the exit the egress's last choosing session took), which is left by only where no other exit
//	           opens. Sessions for one Keep, a connection, a calendar link or a run, share the window kept for it
//	           (fetch_egress_kept.go)
//	window     a userspace connect.Tun inside connect's IpMux, whose upstream is a link through one exit: under auto, a
//	           RemoteUserNatMultiClient of one window client minted as a child of the sidecar's own client through the
//	           Sidecar's api, its provider found by ProviderSpec{BestAvailable} or pinned by id, never more than one at
//	           once (fetch_egress_connect.go); under exits, a bridge link to the policy's exit, which the host builds
//	           (SidecarEgressExitDialer), since the root may import no device/. A window is ready once its link names
//	           its exit, within EgressWindowOpenTimeout, and under exits once that exit has answered its own addresses
//	           on the link besides (exit_addresses.go's EXIT_ADDRESSES), within EgressExitAddressesTimeout
//	names      Resolve looks a name up through the window's own DoH (the Tun's DohCache), its local paths and plain
//	           DNS off, so neither the device's resolver nor its network learns the name; a name under the network's
//	           private suffixes is refused before any lookup leaves. A lookup that got no answer says whether the exit
//	           was silent (ErrSidecarEgressExitSilent), since a dead exit and a name's slow servers end it alike
//	addresses  every answer passes EgressAddressCheck or the whole answer is refused (fetch_address.go): connect's
//	           public check as an auto egress enforces it, the network's overlay blocks and routed subnets, and under
//	           exits the exit's own addresses, its interface addresses and the public address it is reached by, as the
//	           exit answered them once its link opened, held for the session's life, so a public address of the exit's
//	           that hairpins to its own services is refused like its LAN ones; an exits session the exit does not
//	           answer is refused egress_exit_unknown and its window closed before anything leaves by it, and every
//	           session egress_network_unknown while the network's addresses or private names are unknown
//	dials      DialPinned dials only addresses that pass the check, on a port EgressPortAllowed passes, by the Tun's
//	           DialResolvedContext, so no second lookup can rebind it; a redirect's hop is resolved and dialed again by
//	           its caller through the same session, so it is checked again
//	never      a session that cannot open its window fails; nothing falls back to a direct dial from the device's own
//	           stack (IC-7): direct is refused, an auto link takes no local route (its local NAT dials nothing), and
//	           the window's resolver has no host path
//
// Built of nothing that cannot build on js (no file system, no OS resolver), so ur.io's page Worker links it as written
// over its own connect client (CO-48, HARN-M13-03).
//
// Logs name no host, path or address, only the mode and what happened (I-13).
//
// Safe for concurrent use: an egress is fixed once made but for its sessions and last exit under stateLock, and a
// session is fixed once open but for closed and its connections, under its own stateLock, never held across I/O; an
// egress's stateLock is never taken under a session's.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"
)

// One window's link: the packet path out through one exit, beneath the window's userspace stack. Implementations are
// safe for concurrent use.
type SidecarEgressLink interface {
	// The source the window's packets name: the sidecar's own client, whose child the window client is.
	Source() connect.TransferPath
	// The mode the window's packets travel in: Public through an auto exit, Network over a bridge link.
	ProvideMode() connectprotocol.ProvideMode
	// Sends one IP packet out. Takes the packet on success only: a true return transfers ownership, and on false the
	// caller still owns it and returns it (connect's pool rule).
	SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool
	// The exit carrying the link, its provider client id and ISO country (empty where none was reported), and whether
	// it is known yet; changed closes at the next change, armed before the read.
	Exit() (clientId Id, country string, known bool, changed <-chan struct{})
	// Ends the link and joins what it started.
	Close()
}

// What an auto link is opened for.
type SidecarEgressLinkArgs struct {
	// Required country under auto. The live opener resolves it to a location before creating a window.
	Country    string
	LocationId *Id
	// The exit to pin by its provider client id; nil lets the link choose.
	ClientId *Id
	// Choosing: exits not to choose.
	Exclude []Id
}

// Opens auto links: the Sidecar's own over its client generation (fetch_egress_connect.go), or a test's. OpenLink must
// return promptly, the link naming its exit later; everything it starts ends with ctx or the link's Close.
// Implementations are safe for concurrent use.
type SidecarEgressLinks interface {
	OpenLink(ctx context.Context, args *SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error)
}

// Under exits, the host's bridge links to the policy's exit (§22.4's Path row): cli/cmd_fetch_egress.go's in the
// desktop daemon, CSURF's sdk host's in the apps. Implementations are safe for concurrent use.
type SidecarEgressExitDialer interface {
	// A link to the exit selector names, a tag: or sidecar: selector as the policy writes it, which must return
	// promptly, as SidecarEgressLinks.OpenLink.
	OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (SidecarEgressLink, error)
	// The own addresses of the exit link reached, as that exit answered them on the link (EXIT_ADDRESSES, which
	// Sidecar.SidecarEgressExitAddresses asks), and whether it answered: asked once link names its exit, it returns
	// once ctx ends at the latest. A session under exits is refused egress_exit_unknown while they are not known.
	ExitAddresses(ctx context.Context, link SidecarEgressLink) ([]netip.Addr, bool)
}

// The network's addresses and names beyond connect's list (§22.4's Address checks row), read as each session opens.
// Implementations are safe for concurrent use.
type SidecarEgressNetwork interface {
	// The network's overlay blocks and the subnets it routes, or an error where they are not known.
	Prefixes(ctx context.Context) ([]netip.Prefix, error)
	// The network's private suffixes (§12.9's <net>.<root> and alias zones), or an error where they are not known.
	PrivateSuffixes(ctx context.Context) ([]string, error)
}

// What NewSidecarEgress builds on.
type SidecarEgressArgs struct {
	// Bounds every window: they end with it, and so does the egress. Nil is a context that never ends.
	Ctx context.Context
	// Nil takes DefaultFetchSettings.
	Settings *FetchSettings
	// Required: auto's links.
	Links SidecarEgressLinks
	// Required: the network's addresses and names.
	Network SidecarEgressNetwork
	// Under exits; nil, or a nil answer, refuses exits as egress_unavailable.
	ExitDialer func() SidecarEgressExitDialer
	// The resolvers a window's DoH asks; nil takes connect's remote DoH servers. Whatever it says, a window resolves by
	// remote DoH alone, through itself.
	DnsResolverSettings *connect.DnsResolverSettings
	// A window's userspace stack; nil takes connect's defaults.
	TunSettings *connect.TunSettings
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// See the file header.
type SidecarEgress struct {
	ctx                 context.Context
	cancel              context.CancelFunc
	settings            *FetchSettings
	links               SidecarEgressLinks
	network             SidecarEgressNetwork
	exitDialer          func() SidecarEgressExitDialer
	dnsResolverSettings *connect.DnsResolverSettings
	tunSettings         *connect.TunSettings
	clock               Clock
	log                 Logger

	// the windows open at once, EgressWindowMaxCount
	windows *DeviceLimit
	// the model calls' windows open at once, apart from those, EgressModelWindowMaxCount
	modelWindows *DeviceLimit
	// the kept windows being opened, each once for every session that waits for it
	keptOpenings *WorkJoin[*keptEgressWindow, struct{}]

	stateLock sync.Mutex
	// the sessions open, which Close ends
	sessions map[*SidecarEgressSession]bool
	// the windows kept, open or opening, by whom each is kept for: one that a later session for it may use
	keepWindows map[Id]*keptEgressWindow
	// the kept windows open that no session uses, the longest unused first
	idleWindows []*keptEgressWindow
	// the exit the last session that chose one left by, which Fresh avoids; nil before one
	lastExit *Id
	// the exit that opened where none beside it did, by the country asked for, while that is news
	onlyExits map[string]sidecarEgressOnlyExit
}

// An egress over args.
func NewSidecarEgress(args *SidecarEgressArgs) (*SidecarEgress, error) {
	if args == nil || args.Links == nil || args.Network == nil {
		return nil, errors.New("sidecar egress: links and the network's addresses")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	if err := settings.validateEgress(); err != nil {
		return nil, err
	}
	ctx := args.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	exitDialer := args.ExitDialer
	if exitDialer == nil {
		exitDialer = func() SidecarEgressExitDialer { return nil }
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	egress := &SidecarEgress{
		ctx:                 cancelCtx,
		cancel:              cancel,
		settings:            settings,
		links:               args.Links,
		network:             args.Network,
		exitDialer:          exitDialer,
		dnsResolverSettings: args.DnsResolverSettings,
		tunSettings:         args.TunSettings,
		clock:               clock,
		log:                 log,
		sessions:            map[*SidecarEgressSession]bool{},
		keepWindows:         map[Id]*keptEgressWindow{},
		keptOpenings:        NewWorkJoin[*keptEgressWindow, struct{}](),
	}
	egress.windows = NewDeviceLimit(&DeviceLimitArgs{On: fmt.Sprintf("%d windows open", settings.EgressWindowMaxCount),
		MaxCount: settings.EgressWindowMaxCount, Ctx: cancelCtx, OnWait: func() { egress.closeIdleWindow() }, Settings: settings.DeviceLimit, Clock: clock})
	egress.modelWindows = NewDeviceLimit(&DeviceLimitArgs{On: fmt.Sprintf("%d windows of model calls open", settings.EgressModelWindowMaxCount),
		MaxCount: settings.EgressModelWindowMaxCount, Ctx: cancelCtx, Settings: settings.DeviceLimit, Clock: clock})
	return egress, nil
}

// The settings the egress runs on, which its callers' limits sit beside.
func (self *SidecarEgress) Settings() *FetchSettings {
	return self.settings
}

// Ends the egress: every session open, each with its window, and every later session is refused.
func (self *SidecarEgress) Close() {
	self.cancel()
	sessions := func() []*SidecarEgressSession {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Collect(maps.Keys(self.sessions))
	}()
	// a window still opening ends as its open sees the egress closed
	for _, session := range sessions {
		session.Close()
	}
	for self.closeIdleWindow() {
	}
}

// What a session is opened with.
type SidecarEgressSessionArgs struct {
	// A required country under auto. Empty allows any country.
	Country string
	// auto, the default, or exits. direct is refused: a device takes no direct egress through this egress (IC-7), and
	// nothing falls back to one.
	Egress AclComputeEgress
	// Under exits: the policy's exit, a tag: or sidecar: selector.
	Exit string
	// Under auto: the exit to pin by its provider client id; nil lets the egress choose.
	ClientId *Id
	// Under auto, choosing: exits never to choose.
	Exclude []Id
	// Under auto, choosing: an exit to leave by only where no other opens.
	Avoid *Id
	// Under auto, choosing: avoid the exit the egress's last choosing session left by, as Avoid does.
	Fresh bool
	// Whom the session's window is kept for, by a random id: a connection's or a calendar link's record, or a run. The
	// session shares the window kept for it, and leaves it open for the next (fetch_egress_kept.go). Nil, and with
	// Avoid, Fresh or Model, for a window of the session's own.
	Keep *Id
	// A model call's, which holds its window for its whole stream: a window of its own among the model calls', so it
	// waits for none of the tools' places and takes none (§53.7).
	Model bool
}

// The mode the session leaves by, or why its arguments name none.
func (self *SidecarEgressSessionArgs) mode() (AclComputeEgress, error) {
	mode := self.Egress
	if self.Country != "" && ((mode != "" && mode != AclComputeEgressAuto) || !ModelEgress("auto:"+self.Country).valid()) {
		return "", sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "an invalid country route")
	}
	switch mode {
	case AclComputeEgressAuto, "":
		return AclComputeEgressAuto, nil
	case AclComputeEgressExits:
		if self.Exit == "" {
			return "", sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "exits naming no exit")
		}
		return mode, nil
	case AclComputeEgressDirect:
		return "", sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "no direct egress leaves a device through this egress (IC-7)")
	}
	return "", sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "an egress mode this build does not take")
}

// Opens a session: one window, its own or the one kept for args' Keep, ready once its link names its exit. Past
// EgressWindowMaxCount, or a model call's past EgressModelWindowMaxCount, it waits for one to close, as the call ctx
// carries may (DeviceCall), or a part of EgressWindowOpenTimeout where it carries none. Refusals are
// *SidecarEgressErrors.
func (self *SidecarEgress) Session(ctx context.Context, args *SidecarEgressSessionArgs) (*SidecarEgressSession, error) {
	if args == nil {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "a session without its arguments")
	}
	mode, err := args.mode()
	if err != nil {
		return nil, err
	}
	call, _ := deviceCallOf(ctx, &DeviceCallArgs{Timeout: self.settings.EgressWindowOpenTimeout, Settings: self.settings.DeviceLimit, Clock: self.clock})
	session, err := func() (*SidecarEgressSession, error) {
		if args.Keep != nil && args.Avoid == nil && !args.Fresh && !args.Model {
			return self.keptSession(ctx, call, mode, args)
		}
		return self.ownSession(ctx, call, mode, args)
	}()
	if err != nil {
		self.log.Infof("[fetch]egress %s session refused (%s)", mode, SidecarEgressCodeOf(err))
		return nil, err
	}
	return session, nil
}

// A session with a window of its own.
func (self *SidecarEgress) ownSession(ctx context.Context, call *DeviceCall, mode AclComputeEgress, args *SidecarEgressSessionArgs) (*SidecarEgressSession, error) {
	// a place held while the window opens, so the bound counts windows opening too
	windows := self.windows
	if args.Model {
		windows = self.modelWindows
	}
	place, err := self.takePlace(ctx, call, windows)
	if err != nil {
		return nil, err
	}
	session, err := func() (*SidecarEgressSession, error) {
		check, suffixes, err := self.networkChecks(ctx)
		if err != nil {
			return nil, err
		}
		window, err := self.open(ctx, mode, args)
		if err != nil {
			return nil, err
		}
		check.ExitAddresses = window.exitAddrs
		session := self.newSession(mode, check, suffixes, window)
		session.place = place
		if !self.hold(session) {
			window.close()
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the egress has closed")
		}
		return session, nil
	}()
	if err != nil {
		place.GiveBack()
		return nil, err
	}
	return session, nil
}

// A session over window, held to check and suffixes.
func (self *SidecarEgress) newSession(mode AclComputeEgress, check *EgressAddressCheck, suffixes []string, window *sidecarEgressWindow) *SidecarEgressSession {
	ctx, cancel := context.WithCancel(window.ctx)
	return &SidecarEgressSession{
		ctx:      ctx,
		cancel:   cancel,
		egress:   self,
		mode:     mode,
		check:    check,
		suffixes: suffixes,
		window:   window,
	}
}

// Counts session among the open ones, which Close ends, false where the egress has closed.
func (self *SidecarEgress) hold(session *SidecarEgressSession) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil {
		return false
	}
	self.sessions[session] = true
	return true
}

// A place for one window among windows, call waiting for one, or a refusal as busy, or as closed once the egress has.
func (self *SidecarEgress) takePlace(ctx context.Context, call *DeviceCall, windows *DeviceLimit) (*DevicePlace, error) {
	place, err := windows.takeWindow(ctx, call)
	if err == nil {
		return place, nil
	}
	limitErr, limited := deviceLimitErrorOf(err)
	switch {
	case self.ctx.Err() != nil:
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the egress has closed")
	case limited && limitErr.Err != nil:
		return nil, sidecarEgressRefusal(SidecarEgressCodeTimeout, err, "the caller ended before a window was free")
	}
	return nil, sidecarEgressRefusal(SidecarEgressCodeBusy, err, "every window is in use")
}

// Ends session's part in the egress once it has closed: its own window and that window's place, or its use of a kept
// one.
func (self *SidecarEgress) release(session *SidecarEgressSession) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.sessions, session)
	}()
	if session.kept != nil {
		self.leaveKept(session.kept)
		return
	}
	session.window.close()
	session.place.GiveBack()
}

// The exit the last choosing session left by, nil for none.
func (self *SidecarEgress) lastChosenExit() *Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lastExit == nil {
		return nil
	}
	clientId := *self.lastExit
	return &clientId
}

// Notes the exit a choosing session left by, which ends what was known of the country's only one where it is another.
func (self *SidecarEgress) chose(country string, clientId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lastExit = &clientId
	if only, ok := self.onlyExits[country]; ok && only.clientId != clientId {
		delete(self.onlyExits, country)
	}
}

// An exit no other opened beside, and until when a session takes it at once.
type sidecarEgressOnlyExit struct {
	clientId Id
	until    time.Time
}

// Notes that a session avoiding clientId alone waited for another exit and none answered, for EgressOnlyExitKeepTimeout.
func (self *SidecarEgress) foundOnly(country string, clientId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.onlyExits == nil {
		self.onlyExits = map[string]sidecarEgressOnlyExit{}
	}
	self.onlyExits[country] = sidecarEgressOnlyExit{clientId: clientId, until: self.clock.Now().Add(self.settings.EgressOnlyExitKeepTimeout)}
}

// avoid without the exit just seen to be the country's only one: another would be waited for in vain, as the last
// session's was.
func (self *SidecarEgress) withoutOnlyExit(country string, avoid []Id) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	only, ok := self.onlyExits[country]
	if !ok || !self.clock.Now().Before(only.until) {
		return avoid
	}
	return slices.DeleteFunc(avoid, func(clientId Id) bool { return clientId == only.clientId })
}

// What the network holds every session to, as it reads now: the addresses no session dials, an exit's own aside, and the
// names none looks up.
func (self *SidecarEgress) networkChecks(ctx context.Context) (*EgressAddressCheck, []string, error) {
	prefixes, err := self.network.Prefixes(ctx)
	if err != nil {
		return nil, nil, sidecarEgressRefusal(SidecarEgressCodeNetworkUnknown, err, "the network's overlay and routed subnets are not known")
	}
	suffixes, err := self.network.PrivateSuffixes(ctx)
	if err != nil {
		return nil, nil, sidecarEgressRefusal(SidecarEgressCodeNetworkUnknown, err, "the network's private names are not known")
	}
	return &EgressAddressCheck{NetworkPrefixes: slices.Clone(prefixes)}, slices.Clone(suffixes), nil
}

// The window for mode, under exits with the exit's own addresses.
func (self *SidecarEgress) open(ctx context.Context, mode AclComputeEgress, args *SidecarEgressSessionArgs) (*sidecarEgressWindow, error) {
	if mode == AclComputeEgressExits {
		dialer := self.exitDialer()
		if dialer == nil {
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "exits has no host dialer on this device")
		}
		window, err := self.openWindow(ctx, func(windowCtx context.Context, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
			return dialer.OpenExit(windowCtx, args.Exit, receive)
		})
		if err != nil {
			return nil, err
		}
		window.exitAddrs, err = self.exitAddresses(ctx, dialer, window)
		if err != nil {
			// nothing has left by the window: no lookup or dial runs before the session is returned
			window.close()
			return nil, err
		}
		return window, nil
	}
	exclude := slices.Clone(args.Exclude)
	var avoid []Id
	if args.ClientId == nil {
		if args.Avoid != nil && !slices.Contains(exclude, *args.Avoid) {
			avoid = append(avoid, *args.Avoid)
		}
		if last := self.lastChosenExit(); args.Fresh && last != nil && !slices.Contains(exclude, *last) && !slices.Contains(avoid, *last) {
			avoid = append(avoid, *last)
		}
	}
	if len(exclude) == 0 {
		avoid = self.withoutOnlyExit(args.Country, avoid)
	}
	openAuto := func(exclude []Id) (*sidecarEgressWindow, error) {
		linkArgs := &SidecarEgressLinkArgs{Exclude: exclude, Country: args.Country}
		if args.ClientId != nil {
			clientId := *args.ClientId
			linkArgs.ClientId = &clientId
			linkArgs.Exclude = nil
		}
		return self.openWindow(ctx, func(windowCtx context.Context, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
			return self.links.OpenLink(windowCtx, linkArgs, receive)
		})
	}
	window, err := openAuto(slices.Concat(exclude, avoid))
	waited := false
	if err != nil && 0 < len(avoid) && ctx.Err() == nil && self.ctx.Err() == nil {
		// no other exit opened: the avoided one is left by after all
		waited = SidecarEgressCodeOf(err) == SidecarEgressCodeTimeout
		window, err = openAuto(exclude)
	}
	if err != nil {
		return nil, err
	}
	if (args.Country != "" && !strings.EqualFold(args.Country, window.country)) || (args.ClientId != nil && *args.ClientId != window.clientId) {
		window.close()
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the selected exit did not open")
	}
	if args.ClientId == nil {
		self.chose(args.Country, window.clientId)
	}
	if waited && len(exclude) == 0 && len(avoid) == 1 && avoid[0] == window.clientId {
		// a link that failed at once says nothing of the exits there are, and cost no wait to spare the next session
		self.foundOnly(args.Country, window.clientId)
	}
	return window, nil
}

// One window's parts.
type sidecarEgressWindow struct {
	ctx      context.Context
	cancel   context.CancelFunc
	link     SidecarEgressLink
	tun      *connect.Tun
	mux      *connect.IpMux
	hearing  *sidecarEgressHearing
	clientId Id
	country  string
	// under exits, the exit's own addresses as it answered them once the window opened
	exitAddrs []netip.Addr
}

// Whether the link now names another exit than the one the window opened on.
func (self *sidecarEgressWindow) exitChanged() bool {
	clientId, _, known, _ := self.link.Exit()
	return known && clientId != self.clientId
}

// Whether anything from beyond a window's exit came while a lookup was under way. Safe for concurrent use.
type sidecarEgressHearing struct {
	// the lookups listening: with none, no packet is read
	listenerCount atomic.Int64
	// the packets from beyond the exit, of those read
	answerCount atomic.Int64
}

// Listens from now on: heard says whether anything from beyond the exit came since, and end stops listening.
func (self *sidecarEgressHearing) listen() (heard func() bool, end func()) {
	self.listenerCount.Add(1)
	before := self.answerCount.Load()
	return func() bool { return before < self.answerCount.Load() }, func() { self.listenerCount.Add(-1) }
}

// Takes a packet the link brought. An exit accepts a connection only once the far side did, so a SYN+ACK comes from
// beyond it, as every payload does; its bare acknowledgments, its resets and its unreachables are its own.
func (self *sidecarEgressHearing) hear(packet []byte) {
	if self.listenerCount.Load() <= 0 {
		return
	}
	path, payload, err := connect.ParseIpPathWithPayload(packet)
	if err == nil && !path.Rst && (0 < len(payload) || (path.Syn && path.Ack)) {
		self.answerCount.Add(1)
	}
}

// Ends the window: its stack, then its link.
func (self *sidecarEgressWindow) close() {
	self.mux.Close()
	self.link.Close()
	self.cancel()
}

// A window over the link openLink opens, ready once the link names its exit within EgressWindowOpenTimeout of the
// egress's clock, the caller's ctx bounding the wait too.
func (self *SidecarEgress) openWindow(ctx context.Context, openLink func(windowCtx context.Context, receive connect.ReceivePacketFunction) (SidecarEgressLink, error)) (*sidecarEgressWindow, error) {
	windowCtx, cancel := context.WithCancel(self.ctx)
	// the link's replies reach the stack once the mux exists; anything before it is dropped, as a lost packet
	var mux atomic.Pointer[connect.IpMux]
	hearing := &sidecarEgressHearing{}
	receive := func(source connect.TransferPath, provideMode connectprotocol.ProvideMode, ipPath *connect.IpPath, packet []byte) {
		if held := mux.Load(); held != nil {
			hearing.hear(packet)
			held.Receive(source, provideMode, ipPath, packet)
		}
	}
	// A country lookup is part of opening the link. Bound it by the caller's
	// wait without shortening the lifetime of a window already handed off.
	stop := context.AfterFunc(ctx, cancel)
	link, err := openLink(windowCtx, receive)
	stop()
	if err != nil {
		cancel()
		if refusal := (*SidecarEgressError)(nil); errors.As(err, &refusal) {
			return nil, refusal
		}
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "the window's link did not open")
	}
	tun, err := connect.CreateTunWithResolver(windowCtx, self.windowTunSettings(), self.windowResolverSettings())
	if err != nil {
		link.Close()
		cancel()
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "the window's stack did not start")
	}
	held := connect.NewIpMux(windowCtx, tun, link.Source(), link.ProvideMode(), self.settings.EgressSendTimeout, nil, nil, nil, sidecarEgressWindowLog(self.log))
	held.SetUpstream(link.SendPacket)
	mux.Store(held)
	window := &sidecarEgressWindow{ctx: windowCtx, cancel: cancel, link: link, tun: tun, mux: held, hearing: hearing}
	testHookBarrier("fetch_egress.window.open", "")
	if err := self.waitExit(ctx, window); err != nil {
		window.close()
		return nil, err
	}
	return window, nil
}

// The own addresses of the exit window's link named, as the exit answered them through dialer (exit_addresses.go),
// asked within EgressExitAddressesTimeout of the egress's clock, the caller's ctx and the window's life: refused
// egress_exit_unknown where the exit did not answer them, so the check could not refuse them; a caller that ended first
// is a timeout, and an egress that closed first unavailable, as waitExit's are.
func (self *SidecarEgress) exitAddresses(ctx context.Context, dialer SidecarEgressExitDialer, window *sidecarEgressWindow) ([]netip.Addr, error) {
	askCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.clock.AfterFunc(self.settings.EgressExitAddressesTimeout, cancel)
	defer stop()
	stopWindow := context.AfterFunc(window.ctx, cancel)
	defer stopWindow()
	testHookBarrier("fetch_egress.exit_addresses.before", "")
	exitAddrs, known := dialer.ExitAddresses(askCtx, window.link)
	testHookBarrier("fetch_egress.exit_addresses.after", "")
	if !known {
		switch {
		case window.ctx.Err() != nil:
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the egress closed before the exit answered its own addresses")
		case ctx.Err() != nil:
			return nil, sidecarEgressRefusal(SidecarEgressCodeTimeout, ctx.Err(), "the caller ended before the exit answered its own addresses")
		}
		return nil, sidecarEgressRefusal(SidecarEgressCodeExitUnknown, nil, "the exit did not answer its own addresses")
	}
	return slices.Clone(exitAddrs), nil
}

// Waits for window's link to name its exit.
func (self *SidecarEgress) waitExit(ctx context.Context, window *sidecarEgressWindow) error {
	timedOut := make(chan struct{})
	stop := self.clock.AfterFunc(self.settings.EgressWindowOpenTimeout, func() {
		close(timedOut)
	})
	defer stop()
	for {
		clientId, country, known, changed := window.link.Exit()
		if known {
			if clientId == (Id{}) {
				return sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the window named no exit")
			}
			window.clientId, window.country = clientId, country
			return nil
		}
		select {
		case <-changed:
		case <-timedOut:
			return sidecarEgressRefusal(SidecarEgressCodeTimeout, nil, "no exit answered within %s", self.settings.EgressWindowOpenTimeout)
		case <-ctx.Done():
			return sidecarEgressRefusal(SidecarEgressCodeTimeout, ctx.Err(), "the caller ended before an exit answered")
		case <-window.ctx.Done():
			return sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the egress closed before an exit answered")
		}
	}
}

// The log of an egress whose windows' connect parts write to it. Their verbose lines name each host looked up and each
// address dialed, and a device's log names neither at any level (the file header), so those levels stay off.
type sidecarEgressWindowLogger struct {
	Logger
}

// Never enabled, at any level.
func (self sidecarEgressWindowLogger) V(level int32) Verbose {
	return NewNoopLogger().V(level)
}

// What a window's stack, mux and link log to.
func sidecarEgressWindowLog(log Logger) connect.Logger {
	return connectLogger(sidecarEgressWindowLogger{Logger: loggerOrDefault(log)})
}

// A window's stack settings: the caller's or connect's, with the resolver's local paths, bootstrap names and regional
// servers off, so its DoH asks only the remote servers, through the window.
func (self *SidecarEgress) windowTunSettings() *connect.TunSettings {
	var settings connect.TunSettings
	if self.tunSettings != nil {
		settings = *self.tunSettings
	} else {
		settings = *connect.DefaultTunSettings()
	}
	dohSettings := connect.DefaultDohSettings()
	if settings.DohSettings != nil {
		copied := *settings.DohSettings
		dohSettings = &copied
	}
	dohSettings.BootstrapPlainDnsDomains = nil
	dohSettings.RegionalRemoteDoh = false
	dohSettings.IngressCountryCode = ""
	dohSettings.DohServerResolvedCallback = nil
	dohSettings.DohResultCallback = nil
	dohSettings.DnsResolverSettings = self.windowResolverSettings()
	settings.DohSettings = dohSettings
	settings.Log = sidecarEgressWindowLog(self.log)
	return &settings
}

// A window's resolvers: the caller's or connect's remote DoH servers alone, never a local DoH server, the remote plain
// resolvers or the host's.
func (self *SidecarEgress) windowResolverSettings() *connect.DnsResolverSettings {
	var settings connect.DnsResolverSettings
	if self.dnsResolverSettings != nil {
		settings = *self.dnsResolverSettings
	} else {
		settings = *connect.DefaultDnsResolverSettings()
	}
	settings.EnableRemoteDoh = true
	settings.EnableLocalDoh = false
	settings.EnableRemoteDns = false
	settings.EnableLocalDns = false
	settings.LocalDohUrlsIpv4 = nil
	settings.LocalDohUrlsIpv6 = nil
	settings.LocalDnsIpv4 = nil
	settings.LocalDnsIpv6 = nil
	settings.RemoteDohUrlsIpv4 = slices.Clone(settings.RemoteDohUrlsIpv4)
	settings.RemoteDohUrlsIpv6 = slices.Clone(settings.RemoteDohUrlsIpv6)
	settings.RemoteDnsIpv4 = slices.Clone(settings.RemoteDnsIpv4)
	settings.RemoteDnsIpv6 = slices.Clone(settings.RemoteDnsIpv6)
	return &settings
}

// One window of the egress (the file header). Resolve and DialPinned may run concurrently.
type SidecarEgressSession struct {
	// the session's life, within its window's
	ctx      context.Context
	cancel   context.CancelFunc
	egress   *SidecarEgress
	mode     AclComputeEgress
	check    *EgressAddressCheck
	suffixes []string
	window   *sidecarEgressWindow
	// its own window's place among the egress's; nil over a kept one
	place *DevicePlace
	// the kept window it uses, which other sessions may use too; nil over its own
	kept *keptEgressWindow

	stateLock sync.Mutex
	closed    bool
	// over a kept window, the session's connections open, which end with it as those over its own do with the window
	connections map[*keptEgressConnection]bool
}

// The way this session leaves: auto or exits.
func (self *SidecarEgressSession) Mode() AclComputeEgress {
	return self.mode
}

// The exit the session leaves by: its provider client id and ISO country, empty where none was reported.
func (self *SidecarEgressSession) Exit() (Id, string) {
	return self.window.clientId, self.window.country
}

// The checks the session holds an address to (§22.4): a caller judges an address it did not resolve here, an IP
// literal's, by them, as DialPinned does.
func (self *SidecarEgressSession) Check() *EgressAddressCheck {
	return self.check
}

// Ends the session, its connections and its own window, a kept one left for the next session; later lookups and dials
// are refused. Safe to call more than once.
func (self *SidecarEgressSession) Close() error {
	first, connections := func() (bool, []*keptEgressConnection) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false, nil
		}
		self.closed = true
		connections := slices.Collect(maps.Keys(self.connections))
		self.connections = nil
		return true, connections
	}()
	if !first {
		return nil
	}
	self.cancel()
	for _, connection := range connections {
		connection.Conn.Close()
	}
	self.egress.release(self)
	return nil
}

// Whether the session has ended, by Close or with its egress.
func (self *SidecarEgressSession) ended() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed || self.ctx.Err() != nil
}

// A context bounded by timeout on the egress's clock: timedOut reports whether that bound ended it, and release frees
// its timer.
func (self *SidecarEgressSession) bounded(ctx context.Context, timeout time.Duration) (boundedCtx context.Context, timedOut func() bool, release func()) {
	boundedCtx, cancel := context.WithCancel(ctx)
	var fired atomic.Bool
	stop := self.egress.clock.AfterFunc(timeout, func() {
		fired.Store(true)
		cancel()
	})
	// the session's end, or its window's, ends whatever it was doing
	stopSession := context.AfterFunc(self.ctx, cancel)
	return boundedCtx, fired.Load, func() {
		stop()
		stopSession()
		cancel()
	}
}

// Whether the window's link now names another exit than the one the session opened on: a window replaced its exit, so
// what the session sends next would leave by another, which one session never does.
func (self *SidecarEgressSession) exitChanged() bool {
	return self.window.exitChanged()
}

// A lookup or a dial through the window failed: a kept one carries no later session, so what is tried again may leave
// by another exit, as it does over a window of its own.
func (self *SidecarEgressSession) failed() {
	if self.kept != nil {
		self.egress.retireKept(self.kept)
	}
}

// host's addresses through the window's DoH, both families, every one checked (the file header's names and addresses
// rows). An address literal answers itself once checked, with no lookup. Refusals are *SidecarEgressErrors:
// name_refused, address_refused, no_such_host, timeout, unreachable, egress_unavailable for an ended session; a timeout
// or unreachable of a lookup that heard nothing from beyond the exit wraps ErrSidecarEgressExitSilent.
func (self *SidecarEgressSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if self.ended() {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the session has ended")
	}
	if self.exitChanged() {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnreachable, nil, "the window's exit changed")
	}
	settings := self.egress.settings
	if literal, err := netip.ParseAddr(host); err == nil {
		return self.check.CheckAll([]netip.Addr{literal})
	}
	name, ok := egressHostName(host, settings)
	if !ok {
		return nil, sidecarEgressRefusal(SidecarEgressCodeNameRefused, nil, "a host that is no DNS name")
	}
	if EgressPrivateName(name, self.suffixes) {
		return nil, sidecarEgressRefusal(SidecarEgressCodeNameRefused, nil, "a name under the network's private suffix")
	}
	resolveCtx, timedOut, release := self.bounded(ctx, settings.EgressResolveTimeout)
	defer release()
	heard, end := self.window.hearing.listen()
	defer end()
	cache := self.window.tun.DohCache()
	recordTypes := []string{"A"}
	if self.window.tun.Ipv6Enabled() {
		recordTypes = append(recordTypes, "AAAA")
	}
	type answer struct {
		addrs         []netip.Addr
		authoritative bool
	}
	answers := make([]answer, len(recordTypes))
	var queries sync.WaitGroup
	for index, recordType := range recordTypes {
		queries.Add(1)
		go func() {
			defer queries.Done()
			addrs, authoritative := cache.QueryResult(resolveCtx, recordType, name)
			answers[index] = answer{addrs: addrs, authoritative: authoritative}
		}()
	}
	queries.Wait()
	addrs := []netip.Addr{}
	authoritativeCount := 0
	for _, answer := range answers {
		addrs = append(addrs, answer.addrs...)
		if answer.authoritative {
			authoritativeCount += 1
		}
	}
	if len(addrs) == 0 {
		cause := ctx.Err()
		if !heard() {
			cause = ErrSidecarEgressExitSilent
			if ctx.Err() != nil {
				cause = fmt.Errorf("%w: %w", ErrSidecarEgressExitSilent, ctx.Err())
			}
		}
		timeout := timedOut() && ctx.Err() == nil
		if !timeout && authoritativeCount == len(recordTypes) {
			return nil, sidecarEgressRefusal(SidecarEgressCodeNoSuchHost, nil, "the name has no address")
		}
		self.failed()
		if timeout {
			return nil, sidecarEgressRefusal(SidecarEgressCodeTimeout, cause, "the lookup did not answer within %s", settings.EgressResolveTimeout)
		}
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnreachable, cause, "the lookup failed through the window")
	}
	if settings.EgressResolveMaxAddressCount < len(addrs) {
		return nil, sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "a lookup answering %d addresses", len(addrs))
	}
	return self.check.CheckAll(addrs)
}

// A connection to host on port, pinned to addrs, through the window: every address checked again and the port by
// EgressPortAllowed before any socket, the dial with no lookup of its own (the file header's dials row). host names the
// connection for the stack's attribution alone. Refusals are *SidecarEgressErrors: port_refused, address_refused,
// timeout, unreachable, egress_unavailable for an ended session.
func (self *SidecarEgressSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if self.ended() {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the session has ended")
	}
	if self.exitChanged() {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnreachable, nil, "the window's exit changed")
	}
	settings := self.egress.settings
	if !EgressPortAllowed(port, settings) {
		return nil, sidecarEgressRefusal(SidecarEgressCodePortRefused, nil, "a port the egress does not dial")
	}
	checked, err := self.check.CheckAll(addrs)
	if err != nil {
		return nil, err
	}
	name, ok := egressHostName(host, settings)
	if !ok {
		name = checked[0].String()
	}
	dialCtx, timedOut, release := self.bounded(ctx, settings.EgressDialTimeout)
	defer release()
	testHookBarrier("fetch_egress.dial.before", "")
	connection, err := self.window.tun.DialResolvedContext(dialCtx, "tcp", net.JoinHostPort(name, strconv.Itoa(int(port))), checked)
	testHookBarrier("fetch_egress.dial.after", "")
	if err != nil {
		self.failed()
		if timedOut() && ctx.Err() == nil {
			return nil, sidecarEgressRefusal(SidecarEgressCodeTimeout, err, "the dial did not answer within %s", settings.EgressDialTimeout)
		}
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnreachable, err, "the dial failed through the window")
	}
	if self.kept == nil {
		return connection, nil
	}
	return self.keepConnection(connection)
}
