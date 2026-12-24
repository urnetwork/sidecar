//go:build !ios_extension && !sidecar_http && !js

// The direct route for connections and calendar links (DESIGN-COMPUTE §25.8's and §23.7's Path rows, Q-CONN-16;
// QD-1466): CONN's own dialer, from the device's own address with no exit and no URnetwork server. The Sidecar's
// ServiceEgressDialer (fetch_egress_sidecar.go) takes it for direct alone, auto and exits staying the Sidecar's
// SidecarEgress, which never leaves directly (§22.4, IC-7); ServiceEgressModeOf (oauth_egress.go) decides when a
// caller's route is direct: where the policy sets it, or under auto where the caller's record chose it.
//
//	names      a session looks a name up by DoH from the device to the remote resolvers alone, connect's DohCache over
//	           the device's own dial with its local DoH, plain DNS, bootstrap and regional paths off, so the operating
//	           system's resolver is never asked and the device's network sees no name in the clear; a resolver addressed
//	           by name, which only a plain lookup could find, is refused at construction. A name under the network's
//	           private suffixes is refused before any lookup leaves: those are the overlay's (DESIGN §12.9), which a
//	           caller reaches by its overlay seam, never through a public resolver
//	addresses  every answer passes §22.4's EgressAddressCheck, or the whole answer is refused (fetch_address.go):
//	           connect's public check as an auto egress enforces it, and the network's overlay blocks and routed
//	           subnets, read as each session opens, a session refused while they or the network's private names are
//	           unknown; no exit carries a direct session, so no exit's addresses join the check
//	dials      DialPinned dials only addresses that pass the check, on a port §22.4's port rule passes
//	           (EgressPortAllowed), each as a literal by the device's own net.Dialer, connect's host dialer, the one its
//	           resolvers' requests take (on Windows bound to the physical interface, so a device's own connections stay
//	           off a tunnel it provides); no lookup of its own, so nothing rebinds it. The addresses are raced as RFC 8305
//	           orders them, the first connection kept. One caller's port is another's to decide: an outside git host's
//	           (git_host_own.go), whose dial shares every row but that one
//	hosts      a credential only to the hosts the caller lists, https on 443, no redirect followed: the rules of
//	           ServiceEgressSession, which every call through this dialer passes (oauth_egress.go)
//	sessions   each owns its resolver, which ends with the session or with the dialer's context; at most
//	           DirectSessionMaxCount at once, a session past them waiting for one to close as its call may, then refused
//	           (device_limit.go; DESIGN-THIRD-PASS §53.6). Model calls' are counted apart, DirectModelSessionMaxCount
//	           (§53.7)
//
// js has no own-stack dial (ur.io's page Worker reaches the internet only through its connect client), so the js leg
// builds oauth_egress_direct_js.go's stand-in instead, which refuses every session.
//
// Logs name no host, path or address, only what happened (I-13).
//
// Safe for concurrent use: a dialer is fixed once made, its sessions counted by a DeviceLimit, and a session is
// fixed once open but for closed, under its own stateLock, never held across I/O.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"
)

// What NewServiceEgressDirect builds on.
type ServiceEgressDirectArgs struct {
	// Bounds every session: each ends with it. Nil is a context that never ends.
	Ctx context.Context
	// Nil takes DefaultServiceEgressSettings.
	Settings *ServiceEgressSettings
	// §22.4's names, ports and answer bound, the egress's own; nil takes DefaultFetchSettings.
	FetchSettings *FetchSettings
	// Required: the network's addresses and names, as the egress reads them.
	Network SidecarEgressNetwork
	// The resolvers a session's DoH asks, each https and addressed by IP; nil takes connect's remote DoH servers.
	// Whatever else it enables, a session resolves by remote DoH alone.
	DnsResolverSettings *connect.DnsResolverSettings
	// The device's own dial, every resolver's and every pinned one's; nil takes connect's host dialer, a net.Dialer. A
	// test's seam.
	DialContext connect.DialContextFunction
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// See the file header.
type ServiceEgressDirect struct {
	ctx              context.Context
	settings         *ServiceEgressSettings
	fetchSettings    *FetchSettings
	network          SidecarEgressNetwork
	resolverSettings *connect.DnsResolverSettings
	// the resolvers' dial, nil for connect's host dialer
	resolverDial connect.DialContextFunction
	// every pinned dial's
	pinnedDial connect.DialContextFunction
	clock      Clock
	log        Logger

	// the sessions open at once, DirectSessionMaxCount, and the model calls', DirectModelSessionMaxCount
	sessions      *DeviceLimit
	modelSessions *DeviceLimit
}

var _ ServiceEgressDialer = (*ServiceEgressDirect)(nil)

// A direct route over args.
func NewServiceEgressDirect(args *ServiceEgressDirectArgs) (*ServiceEgressDirect, error) {
	if args == nil || args.Network == nil {
		return nil, errors.New("service egress direct: the network's addresses")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultServiceEgressSettings()
	}
	if settings.DirectSessionMaxCount <= 0 || settings.DirectModelSessionMaxCount <= 0 || settings.DirectResolveTimeout <= 0 || settings.DirectDialTimeout <= 0 ||
		settings.DirectDialFallbackDelay <= 0 {
		return nil, errors.New("service egress direct: settings without a session bound, a lookup or dial bound, or a fallback delay")
	}
	fetchSettings := args.FetchSettings
	if fetchSettings == nil {
		fetchSettings = DefaultFetchSettings()
	}
	if err := fetchSettings.validateEgress(); err != nil {
		return nil, err
	}
	resolverSettings, err := serviceEgressDirectResolverSettings(args.DnsResolverSettings)
	if err != nil {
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
	pinnedDial := args.DialContext
	if pinnedDial == nil {
		// the dialer connect's own host dials take, so a pinned dial leaves as the resolvers' do
		pinnedDial = connect.DefaultConnectSettings().NetDialer().DialContext
	}
	return &ServiceEgressDirect{
		ctx:              ctx,
		settings:         settings,
		fetchSettings:    fetchSettings,
		network:          args.Network,
		resolverSettings: resolverSettings,
		resolverDial:     args.DialContext,
		pinnedDial:       pinnedDial,
		clock:            clock,
		log:              log,
		sessions: NewDeviceLimit(&DeviceLimitArgs{On: fmt.Sprintf("%d direct sessions open", settings.DirectSessionMaxCount),
			MaxCount: settings.DirectSessionMaxCount, Ctx: ctx, Settings: fetchSettings.DeviceLimit, Clock: clock}),
		modelSessions: NewDeviceLimit(&DeviceLimitArgs{On: fmt.Sprintf("%d direct sessions of model calls open", settings.DirectModelSessionMaxCount),
			MaxCount: settings.DirectModelSessionMaxCount, Ctx: ctx, Settings: fetchSettings.DeviceLimit, Clock: clock}),
	}, nil
}

// The resolvers a direct session asks: base's, or connect's, remote DoH servers alone, each https and addressed by IP,
// with no local DoH server and no plain resolver of the host's or the remote's, so no name and no resolver's name is
// ever looked up in the clear. base is left as it was.
func serviceEgressDirectResolverSettings(base *connect.DnsResolverSettings) (*connect.DnsResolverSettings, error) {
	var settings connect.DnsResolverSettings
	if base != nil {
		settings = *base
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
	// connect looks a resolver addressed by name up by the remote plain resolvers even while they are off, so there
	// are none
	settings.RemoteDnsIpv4 = nil
	settings.RemoteDnsIpv6 = nil
	settings.RemoteDohUrlsIpv4 = slices.Clone(settings.RemoteDohUrlsIpv4)
	settings.RemoteDohUrlsIpv6 = slices.Clone(settings.RemoteDohUrlsIpv6)
	if settings.TlsConfig != nil {
		settings.TlsConfig = settings.TlsConfig.Clone()
	}
	dohUrls := slices.Concat(settings.RemoteDohUrlsIpv4, settings.RemoteDohUrlsIpv6)
	if len(dohUrls) == 0 {
		return nil, errors.New("service egress direct: no remote DoH server")
	}
	for _, dohUrl := range dohUrls {
		parsed, err := url.Parse(strings.TrimSpace(dohUrl))
		if err != nil || parsed.Scheme != "https" {
			return nil, errors.New("service egress direct: a remote DoH server that is not https")
		}
		if _, err := netip.ParseAddr(parsed.Hostname()); err != nil {
			return nil, errors.New("service egress direct: a remote DoH server addressed by name, which only a plain lookup finds")
		}
	}
	return &settings, nil
}

// A session's DoH: connect's defaults over the dialer's resolvers, asked over the device's own dial, with no bootstrap
// names, regional servers, memory target, seeded order or callbacks.
func (self *ServiceEgressDirect) dohSettings() *connect.DohSettings {
	settings := connect.DefaultDohSettings()
	settings.DnsResolverSettings = self.resolverSettings
	settings.BootstrapPlainDnsDomains = nil
	settings.RegionalRemoteDoh = false
	settings.IngressCountryCode = ""
	settings.DohServerResolvedCallback = nil
	settings.DohResultCallback = nil
	settings.DohPathWarm = nil
	settings.MemoryTarget = nil
	settings.ServerStatsSeed = nil
	settings.ProxySettings = nil
	settings.Log = connectLogger(self.log)
	if self.resolverDial != nil {
		settings.DialContextSettings = &connect.DialContextSettings{DialContext: self.resolverDial}
	}
	return settings
}

// See ServiceEgressDialer: a session from the device's own address, for direct alone. A refusal wraps
// ErrServiceEgressUnavailable: another mode or an exit asked for, no slot free in time, the dialer's context ended, or the
// network's addresses or private names not known.
func (self *ServiceEgressDirect) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	session, err := self.open(ctx, args)
	if err != nil {
		self.log.Infof("[oauth]egress direct session refused (%s)", SidecarEgressCodeOf(err))
		return nil, sidecarServiceEgressError(err)
	}
	return session, nil
}

// The checks of args, a slot, then the network's checks and the session's resolver.
func (self *ServiceEgressDirect) open(ctx context.Context, args *ServiceEgressDialArgs) (*serviceEgressDirectSession, error) {
	if args == nil {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "a session without its arguments")
	}
	if args.Egress != AclComputeEgressDirect {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the direct route takes direct alone")
	}
	if args.Exit != "" || args.ClientId != nil {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "a direct session names no exit")
	}
	sessions := self.sessions
	if args.Model {
		sessions = self.modelSessions
	}
	place, err := self.take(ctx, sessions)
	if err != nil {
		return nil, err
	}
	prefixes, err := self.network.Prefixes(ctx)
	if err != nil {
		place.GiveBack()
		return nil, sidecarEgressRefusal(SidecarEgressCodeNetworkUnknown, err, "the network's overlay and routed subnets are not known")
	}
	suffixes, err := self.network.PrivateSuffixes(ctx)
	if err != nil {
		place.GiveBack()
		return nil, sidecarEgressRefusal(SidecarEgressCodeNetworkUnknown, err, "the network's private names are not known")
	}
	sessionCtx, cancel := context.WithCancel(self.ctx)
	session := &serviceEgressDirectSession{
		direct:   self,
		place:    place,
		ctx:      sessionCtx,
		cancel:   cancel,
		check:    &EgressAddressCheck{NetworkPrefixes: slices.Clone(prefixes)},
		suffixes: slices.Clone(suffixes),
		resolver: connect.NewDohCache(self.dohSettings()),
	}
	// the dialer's end retires the resolver too, whether or not the session's holder closes it
	session.stopResolver = context.AfterFunc(sessionCtx, session.resolver.Close)
	return session, nil
}

// A place among sessions, the dialer's or its model calls', waited for as the call ctx carries may, or a part of the
// lookup's and the dial's timeouts where it carries none; refused as busy, or as unavailable once the dialer's context
// has ended.
func (self *ServiceEgressDirect) take(ctx context.Context, sessions *DeviceLimit) (*DevicePlace, error) {
	call, _ := deviceCallOf(ctx, &DeviceCallArgs{Timeout: self.settings.DirectResolveTimeout + self.settings.DirectDialTimeout,
		Settings: self.fetchSettings.DeviceLimit, Clock: self.clock})
	place, err := sessions.takeWindow(ctx, call)
	if err == nil {
		return place, nil
	}
	limitErr, limited := deviceLimitErrorOf(err)
	switch {
	case self.ctx.Err() != nil:
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the direct route has ended")
	case limited && limitErr.Err != nil:
		return nil, sidecarEgressRefusal(SidecarEgressCodeTimeout, err, "the caller ended before a direct session was free")
	}
	return nil, sidecarEgressRefusal(SidecarEgressCodeBusy, err, "every direct session is in use")
}

// One direct session (the file header). Resolve and DialPinned may run concurrently.
type serviceEgressDirectSession struct {
	direct       *ServiceEgressDirect
	place        *DevicePlace
	ctx          context.Context
	cancel       context.CancelFunc
	check        *EgressAddressCheck
	suffixes     []string
	resolver     *connect.DohCache
	stopResolver func() bool

	stateLock sync.Mutex
	closed    bool
}

// See ServiceEgressDialSession: no exit carries a direct session.
func (self *serviceEgressDirectSession) Exit() (Id, string) {
	return Id{}, ""
}

// See ServiceEgressDialSession: the name by DoH from the device, every answer checked (the file header's names and
// addresses rows). A refusal of a name or an address wraps ErrServiceEgressAddressRefused.
func (self *serviceEgressDirectSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := self.resolve(ctx, host)
	if err != nil {
		return nil, sidecarServiceEgressError(err)
	}
	return addrs, nil
}

// See ServiceEgressDialSession: a connection to one of addrs on port from the device's own stack, every address
// checked again and the port by §22.4's rule before any socket (the file header's dials row). host names the
// connection for its caller alone: nothing is looked up. A refusal of an address or a port wraps
// ErrServiceEgressAddressRefused.
func (self *serviceEgressDirectSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	connection, err := self.dialPinned(ctx, port, addrs)
	if err != nil {
		return nil, sidecarServiceEgressError(err)
	}
	return connection, nil
}

// See ServiceEgressDialSession: ends the session and retires its resolver; later lookups and dials are refused. Safe
// to call more than once.
func (self *serviceEgressDirectSession) Close() error {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.closed = true
		return true
	}()
	if !first {
		return nil
	}
	self.stopResolver()
	self.cancel()
	self.resolver.Close()
	self.place.GiveBack()
	return nil
}

// Whether the session has ended, by Close or with its dialer.
func (self *serviceEgressDirectSession) ended() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed || self.ctx.Err() != nil
}

// A context bounded by timeout on the dialer's clock and by the session's end: timedOut reports whether the bound ended
// it, and release frees its timer.
func (self *serviceEgressDirectSession) bounded(ctx context.Context, timeout time.Duration) (boundedCtx context.Context, timedOut func() bool, release func()) {
	boundedCtx, cancel := context.WithCancel(ctx)
	var fired atomic.Bool
	stop := self.direct.clock.AfterFunc(timeout, func() {
		fired.Store(true)
		cancel()
	})
	stopSession := context.AfterFunc(self.ctx, cancel)
	return boundedCtx, fired.Load, func() {
		stop()
		stopSession()
		cancel()
	}
}

// host's addresses by the session's DoH, both families, every one checked. An address literal answers itself once
// checked, with no lookup. Refusals are *SidecarEgressErrors: name_refused, address_refused, no_such_host, timeout,
// unreachable, egress_unavailable for an ended session.
func (self *serviceEgressDirectSession) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if self.ended() {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the session has ended")
	}
	fetchSettings := self.direct.fetchSettings
	if literal, err := netip.ParseAddr(host); err == nil {
		return self.check.CheckAll([]netip.Addr{literal})
	}
	name, ok := egressHostName(host, fetchSettings)
	if !ok {
		return nil, sidecarEgressRefusal(SidecarEgressCodeNameRefused, nil, "a host that is no DNS name")
	}
	if EgressPrivateName(name, self.suffixes) {
		return nil, sidecarEgressRefusal(SidecarEgressCodeNameRefused, nil, "a name under the network's private suffix")
	}
	timeout := self.direct.settings.DirectResolveTimeout
	resolveCtx, timedOut, release := self.bounded(ctx, timeout)
	defer release()
	recordTypes := []string{"A", "AAAA"}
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
			addrs, authoritative := self.resolver.QueryResult(resolveCtx, recordType, name)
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
		switch {
		case timedOut() && ctx.Err() == nil:
			return nil, sidecarEgressRefusal(SidecarEgressCodeTimeout, nil, "the lookup did not answer within %s", timeout)
		case self.ended():
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the session ended before the lookup answered")
		case authoritativeCount == len(recordTypes):
			return nil, sidecarEgressRefusal(SidecarEgressCodeNoSuchHost, nil, "the name has no address")
		default:
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnreachable, ctx.Err(), "the lookup failed from the device")
		}
	}
	if fetchSettings.EgressResolveMaxAddressCount < len(addrs) {
		return nil, sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "a lookup answering %d addresses", len(addrs))
	}
	return self.check.CheckAll(addrs)
}

// A pinned connection: the port checked, then dialChecked. Refusals are *SidecarEgressErrors: port_refused and
// dialChecked's.
func (self *serviceEgressDirectSession) dialPinned(ctx context.Context, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if self.ended() {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the session has ended")
	}
	if !EgressPortAllowed(port, self.direct.fetchSettings) {
		return nil, sidecarEgressRefusal(SidecarEgressCodePortRefused, nil, "a port the egress does not dial")
	}
	return self.dialChecked(ctx, port, addrs)
}

// See gitHostOwnSession: dialPinned without its port rule, for an outside git host at the port the person typed.
func (self *serviceEgressDirectSession) dialGitHost(ctx context.Context, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if self.ended() {
		return nil, sidecarServiceEgressError(sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the session has ended"))
	}
	connection, err := self.dialChecked(ctx, port, addrs)
	if err != nil {
		return nil, sidecarServiceEgressError(err)
	}
	return connection, nil
}

// A pinned connection on a port its caller has checked: every address checked, then the race within DirectDialTimeout.
// Refusals are *SidecarEgressErrors: address_refused, timeout, unreachable, egress_unavailable for an ended session.
func (self *serviceEgressDirectSession) dialChecked(ctx context.Context, port uint16, addrs []netip.Addr) (net.Conn, error) {
	checked, err := self.check.CheckAll(addrs)
	if err != nil {
		return nil, err
	}
	// RFC 8305 section 4's order: the families interleaved, IPv6 first, each family in its answer's order; a v4-mapped
	// address dialed as the v4 address the check judged, once
	ipv6Addrs := []netip.Addr{}
	ipv4Addrs := []netip.Addr{}
	for _, addr := range checked {
		addr = addr.Unmap()
		switch {
		case addr.Is4() && !slices.Contains(ipv4Addrs, addr):
			ipv4Addrs = append(ipv4Addrs, addr)
		case addr.Is6() && !slices.Contains(ipv6Addrs, addr):
			ipv6Addrs = append(ipv6Addrs, addr)
		}
	}
	ordered := []netip.Addr{}
	for index := 0; index < max(len(ipv6Addrs), len(ipv4Addrs)); index += 1 {
		if index < len(ipv6Addrs) {
			ordered = append(ordered, ipv6Addrs[index])
		}
		if index < len(ipv4Addrs) {
			ordered = append(ordered, ipv4Addrs[index])
		}
	}
	timeout := self.direct.settings.DirectDialTimeout
	dialCtx, timedOut, release := self.bounded(ctx, timeout)
	defer release()
	testHookBarrier("oauth_egress_direct.dial.before", "")
	connection, err := self.race(dialCtx, port, ordered)
	testHookBarrier("oauth_egress_direct.dial.after", "")
	if err != nil {
		switch {
		case timedOut() && ctx.Err() == nil:
			return nil, sidecarEgressRefusal(SidecarEgressCodeTimeout, err, "the dial did not answer within %s", timeout)
		case self.ended():
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "the session ended before the dial answered")
		}
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnreachable, err, "the dial failed from the device")
	}
	return connection, nil
}

// A connection to one of addrs on port from the device's own stack (RFC 8305 section 5): the first dialed at once,
// each next once the one before it fails or DirectDialFallbackDelay passes on the dialer's clock, until ctx ends. The
// first to connect is kept and every other closed; every attempt has ended before the race answers.
func (self *serviceEgressDirectSession) race(ctx context.Context, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no address to dial")
	}
	raceCtx, cancel := context.WithCancel(ctx)
	type attempt struct {
		connection net.Conn
		err        error
	}
	// room for every attempt's answer, so none waits on the race to take it
	results := make(chan attempt, len(addrs))
	var attempts sync.WaitGroup
	defer func() {
		cancel()
		attempts.Wait()
		close(results)
		// whatever connected after the race was decided
		for result := range results {
			if result.connection != nil {
				result.connection.Close()
			}
		}
	}()
	launchedCount := 0
	pendingCount := 0
	launch := func() {
		addr := addrs[launchedCount]
		launchedCount += 1
		pendingCount += 1
		attempts.Add(1)
		go func() {
			defer attempts.Done()
			connection, err := self.direct.pinnedDial(raceCtx, "tcp", netip.AddrPortFrom(addr, port).String())
			results <- attempt{connection: connection, err: err}
		}()
	}
	var fallback chan struct{}
	stopFallback := func() bool { return false }
	defer func() {
		stopFallback()
	}()
	// the next attempt's timer, while an address is left to try
	arm := func() {
		stopFallback()
		fallback = nil
		if launchedCount < len(addrs) && raceCtx.Err() == nil {
			fired := make(chan struct{})
			fallback = fired
			stopFallback = self.direct.clock.AfterFunc(self.direct.settings.DirectDialFallbackDelay, func() {
				close(fired)
			})
		}
	}
	errs := []error{}
	launch()
	arm()
	for {
		select {
		case result := <-results:
			pendingCount -= 1
			if result.err == nil && result.connection != nil {
				return result.connection, nil
			}
			if result.connection != nil {
				result.connection.Close()
			}
			if result.err == nil {
				result.err = errors.New("a dial answered no connection")
			}
			errs = append(errs, result.err)
			if launchedCount < len(addrs) && raceCtx.Err() == nil {
				launch()
				arm()
			} else if pendingCount == 0 {
				return nil, errors.Join(errs...)
			}
		case <-fallback:
			if raceCtx.Err() == nil {
				launch()
			}
			arm()
		}
	}
}

// The Sidecar's direct route (fetch_egress_sidecar.go's composition): over its network's addresses and names as the
// egress reads them, §22.4's rules as its fetch settings hold them, its clock and its log, ending with the Sidecar.
// Nil settings take the defaults.
func newSidecarServiceEgressDirect(sidecar *Sidecar, settings *ServiceEgressSettings) (ServiceEgressDialer, error) {
	direct, err := NewServiceEgressDirect(&ServiceEgressDirectArgs{
		Ctx:           sidecar.ctx,
		Settings:      settings,
		FetchSettings: sidecar.settings.Fetch,
		Network:       &sidecarEgressSidecarNetwork{sidecar: sidecar},
		Clock:         sidecar.clock,
		Log:           sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	return direct, nil
}
