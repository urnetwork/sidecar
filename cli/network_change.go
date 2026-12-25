// The daemon's word to connect that this host's network changed, as an app gives it from its system's path notices
// (sdk's DeviceLocal.NetworkChanged): connect then closes the lines of the old path and dials again at once, where a line
// lost in an outage else waits out a retry that has grown to ReconnectMaxTimeout. With the client connected again, each
// network's store holder that read away is dialed at once too (sidecar's redialStoreHolder).
//
//	notices  the system's own, of an address, a route or a link that changed (WatchLocal, bridge_local_<platform>.go):
//	         nothing is polled, and none of them asks for a right the daemon lacks
//	quiet    a joining Wi-Fi or a renewed lease is a burst of them, read once after QuietTime with none, or after
//	         QuietMaxTime where they go on
//	path     what the daemon's lines leave by, for each family: the default route the system prefers, by its interface and
//	         gateway, and that interface's addresses. A tunnel's is none, so ur tun's, the app's VPN and another VPN come
//	         and go unread; the lines of the daemon stay on the path beneath them. A host whose one way out is a tunnel has
//	         no path here
//	change   another default route in a family, or an address of the path that is gone; an IPv6 address counts by its
//	         network, so the temporary ones that take turns in it are no change. Each word to connect ends live lines, so
//	         a notice that leaves the path as it was gives none, nor does a path that went: there is nothing to dial by
//	         until one is back, which is then a change, the same as before or not
//	failed   a reading that failed, of the routes or of an interface one names, is made again after QuietMaxTime, notice or
//	         none: the notice that asked for it may have been the last of its change, and the lines would stay on a path
//	         that is gone
//
// Where the system gives no notices, as a container may refuse them, the log says so once and connect's own retries stand
// as they did.

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// The watch's tunables.
type urNetworkWatchSettings struct {
	// 1 s: the path is read once the system gave no notice for this long.
	QuietTime time.Duration
	// 5 s: how long notices that go on may put a reading off, and how long after one that failed the next is made.
	QuietMaxTime time.Duration
}

func defaultUrNetworkWatchSettings() *urNetworkWatchSettings {
	return &urNetworkWatchSettings{
		QuietTime:    1 * time.Second,
		QuietMaxTime: 5 * time.Second,
	}
}

// What the watch asks of the platform, which each platform's half of ur tun answers.
type urNetworkSystem interface {
	// See urTunSystem.
	WatchLocal(ctx context.Context, changed func()) error
	// This host's default routes of both families, those through tunnels among them.
	DefaultRoutes() ([]urDefaultRoute, error)
}

// One default route.
type urDefaultRoute struct {
	ipv4 bool
	// its interface
	index int
	// the next hop, invalid for a route that names none
	gateway netip.Addr
	// the system prefers the least
	rank uint64
}

// One interface as the watch reads it: carries for one that is up and no tunnel's, and its addresses.
type urNetworkLink struct {
	carries   bool
	addresses []netip.Prefix
}

// The interface at index, the zero value for one that is gone: only a list that read, and holds none there, says so.
func urReadNetworkLink(index int) (urNetworkLink, error) {
	links, err := net.Interfaces()
	if err != nil {
		return urNetworkLink{}, err
	}
	at := slices.IndexFunc(links, func(link net.Interface) bool { return link.Index == index })
	if at < 0 {
		return urNetworkLink{}, nil
	}
	link := &links[at]
	read := urNetworkLink{carries: urNetworkLinkCarries(link.Name, link.Flags)}
	addresses, err := link.Addrs()
	if err != nil {
		return urNetworkLink{}, err
	}
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil {
			read.addresses = append(read.addresses, prefix)
		}
	}
	return read, nil
}

// Whether the daemon's lines may leave by the interface: up, with its carrier, and no tunnel's.
func urNetworkLinkCarries(name string, flags net.Flags) bool {
	const carrying = net.FlagUp | net.FlagRunning
	return flags&carrying == carrying && !urTunnelLinkName(name)
}

// Whether name is a tunnel's: ur tun's, whose device is ur-<instance> where the platform lets it choose, or one connect
// tells by its name, the app's among them.
func urTunnelLinkName(name string) bool {
	return strings.HasPrefix(name, urTunDevicePrefix) || connect.IsTunnelInterfaceName(name)
}

// What the daemon's lines of one family leave by, the zero value for a family with no way out.
type urNetworkFamily struct {
	index   int
	gateway netip.Addr
	// IPv4's addresses whole, IPv6's as their networks, sorted
	addresses []netip.Prefix
}

// Whether lines on prior have lost it for this.
func (self urNetworkFamily) changedFrom(prior urNetworkFamily) bool {
	if self.index != prior.index || self.gateway != prior.gateway {
		return true
	}
	return slices.ContainsFunc(prior.addresses, func(address netip.Prefix) bool {
		return !slices.Contains(self.addresses, address)
	})
}

// What the daemon's lines leave by.
type urNetworkPath struct {
	ipv4 urNetworkFamily
	ipv6 urNetworkFamily
}

// Whether connect must hear that prior became this.
func (self urNetworkPath) changedFrom(prior urNetworkPath) bool {
	if self.ipv4.index == 0 && self.ipv6.index == 0 {
		return false
	}
	return self.ipv4.changedFrom(prior.ipv4) || self.ipv6.changedFrom(prior.ipv6)
}

// What newUrNetworkWatch takes.
type urNetworkWatchArgs struct {
	// nil where the platform has none
	System urNetworkSystem
	// nil reads the host's interfaces; the zero value, with no error, is one that is gone
	Link func(index int) (urNetworkLink, error)
	// nil for the defaults
	Settings *urNetworkWatchSettings
	// nil is real time
	Clock sidecar.Clock
	Log   sidecar.Logger
	// nil tells connect
	Changed func()
}

// The daemon's watch of this host's network: see the file's comment.
type urNetworkWatch struct {
	system   urNetworkSystem
	link     func(index int) (urNetworkLink, error)
	settings *urNetworkWatchSettings
	clock    sidecar.Clock
	log      sidecar.Logger
	changed  func()
}

func newUrNetworkWatch(args *urNetworkWatchArgs) *urNetworkWatch {
	self := &urNetworkWatch{
		system:   args.System,
		link:     args.Link,
		settings: args.Settings,
		clock:    args.Clock,
		log:      args.Log,
		changed:  args.Changed,
	}
	if self.link == nil {
		self.link = urReadNetworkLink
	}
	if self.settings == nil {
		self.settings = defaultUrNetworkWatchSettings()
	}
	if self.clock == nil {
		self.clock = sidecar.RealClock{}
	}
	if self.log == nil {
		self.log = sidecar.NewNoopLogger()
	}
	if self.changed == nil {
		self.changed = connect.NetworkChanged
	}
	return self
}

// The platform's half, nil where it has none.
func urNetworkPlatform(log sidecar.Logger) urNetworkSystem {
	if urTunPlatform == nil {
		return nil
	}
	system, _ := urTunPlatform(defaultUrTunSettings(), log).(urNetworkSystem)
	return system
}

// Watches until ctx ends or the system gives no more notices. A reader that panics over what the system wrote is a system
// that gives no more: the daemon goes on.
func (self *urNetworkWatch) run(ctx context.Context) {
	var err error
	connect.HandleError(func() {
		err = self.watch(ctx)
	}, func(panicked error) {
		err = fmt.Errorf("the watch panicked: %w", panicked)
	})
	if err != nil && ctx.Err() == nil {
		self.log.Warningf("[network]no notice of a changed network from this system (%v): after an outage the daemon "+
			"dials again as its own retries come", err)
	}
}

func (self *urNetworkWatch) watch(ctx context.Context) error {
	if self.system == nil {
		return errors.ErrUnsupported
	}
	noticed := make(chan struct{}, 1)
	watchCtx, cancel := context.WithCancel(ctx)
	ended := make(chan error, 1)
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		connect.HandleError(func() {
			ended <- self.system.WatchLocal(watchCtx, func() {
				select {
				case noticed <- struct{}{}:
				default:
				}
			})
		}, func(panicked error) {
			ended <- fmt.Errorf("the watch panicked: %w", panicked)
		})
	}()
	defer func() {
		cancel()
		<-watchDone
	}()
	path := urNetworkPath{}
	// due while the last reading failed, nil else
	var again <-chan time.Time
	for known := false; ; {
		select {
		case <-ctx.Done():
			return nil
		case err := <-ended:
			if err == nil {
				err = errors.New("the watch ended")
			}
			return err
		case <-noticed:
		case <-again:
		}
		again = nil
		// the watch's first notice is its start, whose path is what the later ones are held against
		if known && !self.awaitQuiet(ctx, noticed) {
			return nil
		}
		read, err := self.read(path)
		if err != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[network]this host's path did not read: %v", err)
			}
			again = self.clock.After(self.settings.QuietMaxTime)
			continue
		}
		changed := known && read.changedFrom(path)
		path, known = read, true
		if changed {
			self.log.Infof("[network]this host's network changed: the daemon's connections are made again")
			self.changed()
		}
	}
}

// Waits until no notice came for QuietTime, QuietMaxTime at most. False once ctx ended.
func (self *urNetworkWatch) awaitQuiet(ctx context.Context, noticed <-chan struct{}) bool {
	end := self.clock.Now().Add(self.settings.QuietMaxTime)
	for {
		wait := min(self.settings.QuietTime, end.Sub(self.clock.Now()))
		if wait <= 0 {
			return ctx.Err() == nil
		}
		quiet := make(chan struct{})
		stop := self.clock.AfterFunc(wait, func() {
			close(quiet)
		})
		select {
		case <-ctx.Done():
			stop()
			return false
		case <-quiet:
			return true
		case <-noticed:
			stop()
		}
	}
}

// The path as it stands. Of routes the system prefers alike the one of prior stays the path's, as macOS leaves the host's
// own default routes, once a VPN's stands before them.
func (self *urNetworkWatch) read(prior urNetworkPath) (urNetworkPath, error) {
	routes, err := self.system.DefaultRoutes()
	if err != nil {
		return urNetworkPath{}, err
	}
	links := map[int]urNetworkLink{}
	family := func(ipv4 bool, prior urNetworkFamily) (urNetworkFamily, error) {
		best := urNetworkFamily{}
		bestRank := uint64(0)
		for _, route := range routes {
			if route.ipv4 != ipv4 || route.index == 0 {
				continue
			}
			link, ok := links[route.index]
			if !ok {
				// one that went since the routes were read carries nothing, but of one that did not read nothing is known
				if link, err = self.link(route.index); err != nil {
					return urNetworkFamily{}, err
				}
				links[route.index] = link
			}
			addresses := urNetworkAddresses(link.addresses, ipv4)
			if !link.carries || len(addresses) == 0 {
				continue
			}
			stays := route.index == prior.index && route.gateway == prior.gateway
			if best.index == 0 || route.rank < bestRank || route.rank == bestRank && stays {
				best = urNetworkFamily{index: route.index, gateway: route.gateway, addresses: addresses}
				bestRank = route.rank
			}
		}
		return best, nil
	}
	path := urNetworkPath{}
	if path.ipv4, err = family(true, prior.ipv4); err != nil {
		return urNetworkPath{}, err
	}
	if path.ipv6, err = family(false, prior.ipv6); err != nil {
		return urNetworkPath{}, err
	}
	return path, nil
}

// The addresses of one family that lines to other networks come from, IPv6's as their networks, sorted with no repeats.
func urNetworkAddresses(addresses []netip.Prefix, ipv4 bool) []netip.Prefix {
	kept := []netip.Prefix{}
	for _, address := range addresses {
		if address.Addr().Is4() != ipv4 || !address.Addr().IsGlobalUnicast() {
			continue
		}
		if ipv4 {
			address = netip.PrefixFrom(address.Addr(), address.Addr().BitLen())
		} else {
			address = address.Masked()
		}
		if !slices.Contains(kept, address) {
			kept = append(kept, address)
		}
	}
	slices.SortFunc(kept, func(a netip.Prefix, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	return kept
}
