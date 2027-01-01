// ur tun's tunnel by way of its helper (§17.11.1), for a daemon that runs as the person: what every system's half has in
// common. The helper opens the tunnel and sets what is set on it, with an administrator's rights; this file asks it, over
// tunhelper's two messages. How the helper is called, and how the packets come, is each system's (tun_helper_darwin.go,
// tun_helper_windows.go).
//
//	ask      every change sends all that is wanted, never the change: the helper finds the difference
//	bounds   what the helper would refuse is left out here first, so a range or a name it takes none of is counted or
//	         said, and never ends the tunnel
//	sockets  the daemon's own go round the tunnel while it carries default traffic, bound to the default route's
//	         interface, which takes no right: bound before it is asked for, let go once it is off
//	hold     once default traffic is on the tunnel it stays there until it is asked off: between two networks the host has
//	         no default route, and the next one finds the host's traffic held
//	lost     a helper that ends takes the tunnel with it: the device closes, and the daemon brings the tunnel back
//	         (bridge_wire.go's returnLostTun)

package cli

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/tunhelper"
)

// Why the helper holds default traffic off the tunnel, beside what the system refused.
var (
	// No default route leaves by another interface, so the daemon's own transport would have no way out.
	errUrTunExitsNoDefault = errors.New("no default route leaves this host by another interface for the daemon's own " +
		"transport to keep")
	// Another program's route holds one of IPv4's or IPv6's halves, or a part of one, as another VPN's does.
	errUrTunExitsHalfInUse = errors.New("another program's route holds half of IPv4's or IPv6's space, as another " +
		"VPN's does")
)

// A helper from before the messages that this ur has (tunhelper.OldestBuild).
var errUrTunHelperOld = errors.New("ur tun's helper is older than this ur, so no tunnel was opened. Run: ur tun helper install")

// What the helper's half of a system does its own way.
type urTunHelperHost struct {
	// The build in the welcome for this connection.
	build    int
	settings *urTunSettings
	// The system's name, which a refusal of its begins with.
	name string
	// The interfaces of the host's own default routes, IPv4's and IPv6's, beside the tunnel's: 0 for none.
	defaultInterfaces func(device string) (index4 uint32, index6 uint32, err error)
	// The routes of the system's table, which takes no right to read, without the default ones and those that hold nothing.
	heldRoutes func(device string) ([]urTunHeldRoute, error)
	// Why default traffic has to stay off while the daemon's sockets go by the interface index4, nil where nothing keeps
	// it off. It may be nil itself.
	hold func(index4 uint32) error
	// Who has default traffic already, as this system knows it, errUrTunExitsHalfInUse where nil.
	inUse              error
	setEgressInterface func(index4 uint32, index6 uint32)
	networkChanged     func()
	// What the tunnel gets of a family in which the network gives it no address (tun_own_address.go), nil for nothing.
	ownAddresses func() (ipv4 netip.Addr, ipv6 netip.Addr)
	// The step a person takes where the system's resolver did not take the zones.
	resolverStep func(resolver netip.Addr, zones []string) string
}

// A route of the system's table, and whether it goes into the tunnel.
type urTunHeldRoute struct {
	to  netip.Prefix
	own bool
}

// The connection to a helper that opened a tunnel. next is for one goroutine, the others for any.
type urTunHelperConn interface {
	// Sends all that is wanted.
	send(wanted any) error
	// Waits for the helper's next answer.
	next(done any) error
	// Has the helper take everything off: an answer or the connection's end says that it has.
	finish() error
	Close() error
}

// The packets of the tunnel.
type urTunHelperDevice interface {
	Read(bufs [][]byte, sizes []int, offset int) (int, error)
	Write(bufs [][]byte, offset int) (int, error)
	BatchSize() int
	Close() error
}

var errUrTunNoHelper = errors.New("default traffic needs the current ur tunnel helper for routes and DNS")

var _ urTunNamedInterface = (*urTunHelperInterface)(nil)
var _ urTunTranslatorInterface = (*urTunHelperInterface)(nil)

// A tunnel the helper opened. Its configuration calls are serialized.
type urTunHelperInterface struct {
	host   *urTunHelperHost
	conn   urTunHelperConn
	device urTunHelperDevice
	name   string
	// the host's ownAddresses, as the tunnel found them
	ownIpv4 netip.Addr
	ownIpv6 netip.Addr
	// each answer of the helper's, and its end
	dones chan *tunhelper.Done
	lost  chan struct{}

	stateLock sync.Mutex
	// what is wanted, the translator's address and range apart
	wanted              tunhelper.Set
	translatorAddress   netip.Addr
	translatorInstances netip.Prefix
	// what other interfaces had in the network's own ranges at the last look
	beside []netip.Prefix
	// the interfaces connect's sockets are bound to, 0 for unbound
	boundIndex4 uint32
	boundIndex6 uint32
	closed      bool
}

// The tunnel name, which the helper at conn just opened.
func newUrTunHelperInterface(host *urTunHelperHost, conn urTunHelperConn, device urTunHelperDevice, name string) *urTunHelperInterface {
	self := &urTunHelperInterface{
		host:   host,
		conn:   conn,
		device: device,
		name:   name,
		dones:  make(chan *tunhelper.Done),
		lost:   make(chan struct{}),
	}
	if host.ownAddresses != nil {
		self.ownIpv4, self.ownIpv6 = host.ownAddresses()
	}
	go self.listen()
	return self
}

func (self *urTunHelperInterface) Name() string {
	return self.name
}

// A read that ends since the helper has says so.
func (self *urTunHelperInterface) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	count, err := self.device.Read(bufs, sizes, offset)
	if err != nil {
		select {
		case <-self.lost:
			return count, fmt.Errorf("%w (%v)", errUrTunHelperLost, err)
		default:
		}
	}
	return count, err
}

func (self *urTunHelperInterface) Write(bufs [][]byte, offset int) (int, error) {
	return self.device.Write(bufs, offset)
}

func (self *urTunHelperInterface) BatchSize() int {
	return self.device.BatchSize()
}

// Hands over each answer until the helper ends, which ends the tunnel: nothing keeps its routes in step any more.
func (self *urTunHelperInterface) listen() {
	defer func() {
		close(self.lost)
		self.device.Close()
	}()
	for {
		done := &tunhelper.Done{}
		if err := self.conn.next(done); err != nil {
			return
		}
		select {
		case self.dones <- done:
		case <-time.After(self.host.settings.PlatformTimeout):
			// nobody asked
			return
		}
	}
}

// Sends all that is wanted, and answers what the helper did. The caller holds stateLock.
func (self *urTunHelperInterface) askWithLock() (*tunhelper.Done, error) {
	if self.closed {
		return nil, errUrTunClosed
	}
	wanted := self.wanted
	wanted.TunnelDns = wanted.DefaultTraffic
	wanted.Addresses = slices.Clone(wanted.Addresses)
	if self.ownIpv4.IsValid() && !slices.ContainsFunc(wanted.Addresses, netip.Addr.Is4) && (0 < len(wanted.Routes) || wanted.DefaultTraffic) {
		wanted.Addresses = append(wanted.Addresses, self.ownIpv4)
	}
	if self.translatorAddress.IsValid() {
		wanted.Addresses = append(wanted.Addresses, self.translatorAddress)
		wanted.Routes = append(slices.Clone(wanted.Routes), self.translatorInstances)
		wanted.Own = append(slices.Clone(wanted.Own), self.translatorInstances)
	} else if self.ownIpv6.IsValid() && wanted.DefaultTraffic {
		wanted.Addresses = append(wanted.Addresses, self.ownIpv6)
	}
	// the helper would end the tunnel over it
	if err := wanted.Check(); err != nil {
		return nil, fmt.Errorf("ur's tunnel helper takes no such tunnel: %w", err)
	}
	if err := self.conn.send(&wanted); err != nil {
		return nil, errUrTunHelperLost
	}
	select {
	case done := <-self.dones:
		for _, refusal := range done.Refused {
			// another account's tunnel may have taken the tunnel's own address since this one chose it: the next ask, which
			// the tun's next sync brings, has another
			if refusal.What == tunhelper.ChangeAddress && syscall.Errno(refusal.Errno) == syscall.EADDRINUSE && self.host.ownAddresses != nil {
				ownIpv4, ownIpv6 := self.host.ownAddresses()
				if refusal.Ipv6 {
					self.ownIpv6 = ownIpv6
				} else {
					self.ownIpv4 = ownIpv4
				}
			}
		}
		if 0 < done.FailedCount {
			return done, fmt.Errorf("%s refused %s", self.host.name, done.Why())
		}
		return done, nil
	case <-self.lost:
		return nil, errUrTunHelperLost
	case <-time.After(self.host.settings.PlatformTimeout):
		// an answer that comes later would be taken for the next one's
		self.conn.Close()
		return nil, fmt.Errorf("%w: it did not answer in time", errUrTunHelperLost)
	}
}

func (self *urTunHelperInterface) SetAddresses(addresses []netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.wanted.Addresses = slices.DeleteFunc(slices.Clone(addresses), func(address netip.Addr) bool {
		return !tunhelper.AddressAllowed(address)
	})
	_, err := self.askWithLock()
	return err
}

var _ urTunOwnInterface = (*urTunHelperInterface)(nil)

func (self *urTunHelperInterface) SetOwn(ranges []netip.Prefix) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.wanted.Own = slices.DeleteFunc(slices.Clone(ranges), func(one netip.Prefix) bool { return !tunhelper.RouteAllowed(one) })
}

// A table that doesn't read says nothing new.
func (self *urTunHelperInterface) OwnChanged() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held, err := self.host.heldRoutes(self.name)
	if err != nil {
		return false
	}
	beside, own := []netip.Prefix{}, slices.Clone(self.wanted.Own)
	if self.translatorAddress.IsValid() {
		own = append(own, self.translatorInstances)
	}
	for _, other := range held {
		if !other.own && slices.ContainsFunc(own, other.to.Overlaps) {
			beside = append(beside, other.to)
		}
	}
	slices.SortFunc(beside, func(a netip.Prefix, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	changed := !slices.Equal(beside, self.beside)
	self.beside = beside
	return changed
}

// Answers the routes that another interface has, whole or in part, those the helper takes none of among them. The helper
// says how many it left, and the table which ones.
func (self *urTunHelperInterface) SetRoutes(routes []netip.Prefix) ([]netip.Prefix, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.wanted.Routes = slices.DeleteFunc(slices.Clone(routes), func(route netip.Prefix) bool {
		return !tunhelper.RouteAllowed(route)
	})
	done, err := self.askWithLock()
	if done == nil {
		return nil, err
	}
	table := []urTunHeldRoute{}
	if 0 < done.LeftCount {
		held, tableErr := self.host.heldRoutes(self.name)
		if tableErr != nil {
			err = errors.Join(err, fmt.Errorf("the routes did not read (%v)", tableErr))
		}
		table = held
	}
	conflicts := []netip.Prefix{}
	for _, route := range routes {
		if !tunhelper.RouteAllowed(route) || urTunHeldByOther(table, route) {
			conflicts = append(conflicts, route)
		}
	}
	return conflicts, err
}

// Whether table has route, or a part of it, not in the tunnel but with another interface: by itself, in a range around it
// or in a narrower one. The tunnel has what it has by the same range or by both halves of it (tunhelper.Beside).
func urTunHeldByOther(table []urTunHeldRoute, route netip.Prefix) bool {
	inTunnel := func(to netip.Prefix) bool {
		has := func(one netip.Prefix) bool { return slices.Contains(table, urTunHeldRoute{to: one, own: true}) }
		halves := tunhelper.Halves(to)
		return has(to) || has(halves[0]) && has(halves[len(halves)-1])
	}
	return slices.ContainsFunc(table, func(held urTunHeldRoute) bool {
		switch {
		case held.own || !held.to.Overlaps(route):
			return false
		case held.to.Bits() <= route.Bits():
			return !inTunnel(route)
		}
		return !inTunnel(held.to)
	})
}

// Answers the step a person takes for the zones the helper takes none of, or that another program's rule has.
func (self *urTunHelperInterface) SetResolver(resolver netip.Addr, zones []string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !resolver.IsValid() {
		zones = nil
	}
	allowedZones := []string{}
	for _, zone := range zones {
		if name, ok := urTunZoneName(zone, self.host.settings); ok && tunhelper.ZoneAllowed(name) &&
			tunhelper.AddressAllowed(resolver) {
			allowedZones = append(allowedZones, name)
		}
	}
	self.wanted.Zones, self.wanted.Resolver = allowedZones, resolver
	if !tunhelper.AddressAllowed(resolver) {
		self.wanted.Resolver = netip.Addr{}
	}
	done, err := self.askWithLock()
	if done == nil || done.Names && len(allowedZones) == len(zones) {
		return "", err
	}
	return self.host.resolverStep(resolver, zones), err
}

// Asks for default traffic, connect's sockets bound first, or for none, and lets them go after. It answers whether the
// default route rides the tunnel, and why not where it was asked for.
func (self *urTunHelperInterface) SetExits(exits bool) (bool, error) {
	// Older readers reject an unknown field by closing the tunnel.
	if exits && self.host.build < tunhelper.BuildTunnelDns {
		return false, fmt.Errorf("%w. Run ur tun helper install to update it", errUrTunNoHelper)
	}
	rebound, on, err := func() (bool, bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		wasOn := self.wanted.DefaultTraffic
		off := func(reason error) (bool, bool, error) {
			self.wanted.DefaultTraffic = false
			done, err := self.askWithLock()
			// The first attempt may have published dns before the
			// helper refused a route. Keep the binding through rollback.
			restore := wasOn || self.boundIndex4 != 0 || self.boundIndex6 != 0
			if restore && done != nil && !done.Names {
				err = errors.Join(err, errors.New("the tunnel helper could not restore split DNS"))
			}
			if done == nil || 0 < done.FailedCount || restore && !done.Names {
				// a part may still be on, and the daemon's own sockets must go round it
				self.wanted.DefaultTraffic = wasOn
				return false, false, errors.Join(reason, err)
			}
			self.bind(0, 0)
			return false, false, errors.Join(reason, err)
		}
		if !exits {
			return off(nil)
		}
		index4, index6, readErr := self.host.defaultInterfaces(self.name)
		if readErr != nil {
			index4, readErr = 0, fmt.Errorf("the routes did not read (%v)", readErr)
		}
		rebound := false
		if index4 != 0 {
			if index6 == 0 {
				index6 = index4
			}
			if self.host.hold != nil {
				if err := self.host.hold(index4); err != nil {
					return off(err)
				}
			}
			rebound = self.bind(index4, index6)
		} else if !wasOn {
			if readErr != nil {
				return off(readErr)
			}
			return off(errUrTunExitsNoDefault)
		}
		// with no way out of the host now, what is on stays, and the sockets stay bound as they are: taken off, the next
		// network would carry the host's traffic beside the tunnel until the next sync
		self.wanted.DefaultTraffic = true
		done, err := self.askWithLock()
		if done == nil {
			return false, false, err
		}
		switch done.DefaultTraffic {
		case tunhelper.DefaultOn:
			if !done.Names {
				err = errors.Join(err, errors.New("the tunnel helper did not cover ordinary DNS"))
			}
			// Older helpers can acknowledge a failed repair. Keep the request and the socket bindings until a clean reply.
			if err != nil {
				return rebound || !wasOn, false, errors.Join(err, readErr)
			}
			return rebound || !wasOn, true, readErr
		case tunhelper.DefaultNoDefaultRoute:
			return off(errUrTunExitsNoDefault)
		case tunhelper.DefaultHalfInUse:
			if self.host.inUse != nil {
				return off(self.host.inUse)
			}
			return off(errUrTunExitsHalfInUse)
		}
		why := done.Why()
		if why == "" {
			why = "the default route"
		}
		reason := fmt.Errorf("%s refused %s", self.host.name, why)
		if wasOn && done.DefaultTraffic == tunhelper.DefaultRefused {
			// An off request would remove the coverage that survived the failed repair.
			return rebound, false, reason
		}
		return off(reason)
	}()
	if rebound {
		// a socket made before the binding takes the tunnel's way: connect's transports dial again, bound
		self.host.networkChanged()
	}
	return on, err
}

// Binds connect's sockets to come to the two interfaces, or to none, and answers whether that is a change.
func (self *urTunHelperInterface) bind(index4 uint32, index6 uint32) bool {
	if self.boundIndex4 == index4 && self.boundIndex6 == index6 {
		return false
	}
	self.host.setEgressInterface(index4, index6)
	self.boundIndex4, self.boundIndex6 = index4, index6
	return true
}

// The translator's own address and the range of the instances' (urTunTranslatorInterface).
func (self *urTunHelperInterface) SetTranslator(own netip.Addr, instances netip.Prefix) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !own.Is6() || !tunhelper.AddressAllowed(own) || !instances.Addr().Is6() || !tunhelper.RouteAllowed(instances.Masked()) {
		return errors.New("the translator's addresses are not the tunnel's to have")
	}
	self.translatorAddress, self.translatorInstances = own, instances.Masked()
	_, err := self.askWithLock()
	return err
}

// Has the helper take everything off, waits until it has, and ends the tunnel.
func (self *urTunHelperInterface) Close() error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		self.closed = true
		if self.conn.finish() == nil {
			select {
			case <-self.dones:
			case <-self.lost:
			case <-time.After(self.host.settings.PlatformTimeout):
			}
		}
		self.conn.Close()
		self.bind(0, 0)
	}()
	return self.device.Close()
}
