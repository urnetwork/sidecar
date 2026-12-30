//go:build darwin

// ur tun's tunnel by way of ur-tun-helper on macOS (§17.11.1), for a daemon that runs as the person. The helper opens
// the utun and sets what is set on it, as root; this file asks it, over tunhelper's two messages, and reads and writes
// the packets on the descriptor it hands over. A daemon that is root opens its own, as before (tun_darwin.go).
//
//	ask      every change sends all that is wanted, never the change: the helper finds the difference
//	bounds   what the helper would refuse is left out here first, so a range or a name it takes none of is counted or
//	         said, and never ends the tunnel
//	sockets  the daemon's own go round the tunnel while it carries default traffic, bound to the default route's
//	         interface, which takes no right: bound before it is asked for, let go once it is off
//	lost     a helper that ends takes the tunnel with it: the device closes, and the daemon brings the tunnel back
//	         (bridge_wire.go's returnLostTun)

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tunhelper"
)

// The helper's label and the start of its files' names (tun_helper_install_darwin.go), each with a person's number.
const urTunHelperLabel = "network.ur.tun-helper"

// Where launchd listens for the person uid.
func urTunHelperSocketPath(uid int) string {
	return fmt.Sprintf("/var/run/%s.%d.sock", urTunHelperLabel, uid)
}

// What one's own build of ur hears from a helper that an ur of ours installed.
var errUrTunHelperNotOurs = errors.New("ur tun's helper answers only an ur signed by URnetwork. For your own build, run its own ur tun helper install")

var _ urTunSystem = (*urTunHelperSystem)(nil)
var _ urTunPastEndSystem = (*urTunHelperSystem)(nil)

// macOS' half of ur tun, whichever way its tunnel opens. All that only reads is urTunDarwinSystem's own.
type urTunHelperSystem struct {
	*urTunDarwinSystem
	// Whether this daemon may open a tunnel by itself.
	privileged func() bool
	socketPath string
	device     func(file *os.File) (tun.Device, error)
}

func newUrTunHelperSystem(settings *urTunSettings, log sidecar.Logger) urTunSystem {
	return &urTunHelperSystem{
		urTunDarwinSystem: newUrTunDarwinSystem(settings, log).(*urTunDarwinSystem),
		privileged:        func() bool { return os.Geteuid() == 0 },
		socketPath:        urTunHelperSocketPath(os.Getuid()),
		// with an MTU it would set one, which takes root: the helper has
		device: func(file *os.File) (tun.Device, error) { return tun.CreateTUNFromFile(file, 0) },
	}
}

// Calls the helper, which launchd starts for the call: its welcome, and the tunnel's descriptor where open asks for one.
func urTunHelperCall(socketPath string, open bool, timeout time.Duration) (*net.UnixConn, *tunhelper.Welcome, *os.File, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, nil, nil, err
	}
	welcome, device, err := func() (*tunhelper.Welcome, *os.File, error) {
		conn.SetDeadline(time.Now().Add(timeout))
		wire, err := tunhelper.Encode(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: open})
		if err != nil {
			return nil, nil, err
		}
		if _, err := conn.Write(wire); err != nil {
			return nil, nil, err
		}
		// a descriptor comes beside the welcome's first bytes, closed on exec by net
		start, rights := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
		count, rightsByteCount, _, _, err := conn.ReadMsgUnix(start, rights)
		if err == nil && count == 0 {
			err = io.EOF
		}
		if err != nil {
			return nil, nil, err
		}
		var device *os.File
		if messages, err := unix.ParseSocketControlMessage(rights[:rightsByteCount]); err == nil && 0 < len(messages) {
			if fds, err := unix.ParseUnixRights(&messages[0]); err == nil && 0 < len(fds) {
				// as wireguard's own utun is, so that a close ends a read
				unix.SetNonblock(fds[0], true)
				device = os.NewFile(uintptr(fds[0]), "utun")
			}
		}
		welcome := &tunhelper.Welcome{}
		err = tunhelper.Read(io.MultiReader(bytes.NewReader(start), conn), welcome)
		if err == nil && welcome.Refused {
			return nil, nil, errUrTunHelperNotOurs
		}
		if err == nil && open && device == nil {
			err = errors.New("no descriptor came with it")
		}
		if err != nil {
			device.Close()
			return nil, nil, err
		}
		return welcome, device, nil
	}()
	if err != nil {
		conn.Close()
		if err == errUrTunHelperNotOurs {
			return nil, nil, nil, err
		}
		return nil, nil, nil, fmt.Errorf("ur's tunnel helper did not answer: %w", err)
	}
	conn.SetDeadline(time.Time{})
	return conn, welcome, device, nil
}

// Opens the tunnel by the daemon's own right, or by the helper. The system names it either way.
func (self *urTunHelperSystem) Open(name string, mtu int) (urTunInterface, error) {
	if self.privileged() {
		return self.urTunDarwinSystem.Open(name, mtu)
	}
	if mtu != tunhelper.Mtu {
		return nil, fmt.Errorf("ur's tunnel helper opens a tunnel of MTU %d, not %d", tunhelper.Mtu, mtu)
	}
	conn, welcome, file, err := urTunHelperCall(self.socketPath, true, self.settings.PlatformTimeout)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ECONNREFUSED) {
		return nil, &urTunPrivilegeError{text: urTunDarwinPrivilegeText}
	}
	if err != nil {
		return nil, err
	}
	device, err := self.device(file)
	if err != nil {
		file.Close()
		conn.Close()
		return nil, err
	}
	index, err := self.interfaceIndex(welcome.Device)
	if err != nil {
		device.Close()
		conn.Close()
		return nil, err
	}
	ownIpv4, ownIpv6 := self.ownAddresses()
	iface := &urTunHelperInterface{
		system:     self,
		ownIpv4:    ownIpv4,
		ownIpv6:    ownIpv6,
		conn:       conn,
		device:     device,
		name:       welcome.Device,
		index:      index,
		dones:      make(chan *tunhelper.Done),
		lost:       make(chan struct{}),
		eventsDone: make(chan struct{}),
	}
	go func() {
		defer close(iface.eventsDone)
		for range device.Events() {
		}
	}()
	go iface.listen()
	return iface, nil
}

// Has the helper take off what a tunnel that died left, which it does whenever it is called.
func (self *urTunHelperSystem) ClearPastEnd(name string) {
	if self.privileged() {
		self.urTunDarwinSystem.ClearPastEnd(name)
		return
	}
	if conn, _, _, err := urTunHelperCall(self.socketPath, false, self.settings.PlatformTimeout); err == nil {
		conn.Close()
	}
}

var _ urTunNamedInterface = (*urTunHelperInterface)(nil)
var _ urTunCarvedInterface = (*urTunHelperInterface)(nil)
var _ urTunTranslatorInterface = (*urTunHelperInterface)(nil)

// A tunnel the helper opened. Its configuration calls are serialized.
type urTunHelperInterface struct {
	system     *urTunHelperSystem
	conn       *net.UnixConn
	device     tun.Device
	name       string
	index      int
	eventsDone chan struct{}
	// what the tunnel gets of a family in which the network gives it no address (tun_own_address_darwin.go)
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
	// the interfaces connect's sockets are bound to, 0 for unbound
	boundIndex4 int
	boundIndex6 int
	closed      bool
}

func (self *urTunHelperInterface) Name() string {
	return self.name
}

// As urTunDarwinInterface's; a read that ends since the helper has says so.
func (self *urTunHelperInterface) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < urTunDarwinFamilyByteCount {
		return 0, fmt.Errorf("a utun read needs %d bytes in front of each packet", urTunDarwinFamilyByteCount)
	}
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
		if err := tunhelper.Read(self.conn, done); err != nil {
			return
		}
		select {
		case self.dones <- done:
		case <-time.After(self.system.settings.PlatformTimeout):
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
	wanted.Addresses = slices.Clone(wanted.Addresses)
	if !slices.ContainsFunc(wanted.Addresses, netip.Addr.Is4) && (0 < len(wanted.Routes) || wanted.DefaultTraffic) {
		wanted.Addresses = append(wanted.Addresses, self.ownIpv4)
	}
	if self.translatorAddress.IsValid() {
		wanted.Addresses = append(wanted.Addresses, self.translatorAddress)
		wanted.Routes = append(slices.Clone(wanted.Routes), self.translatorInstances)
	} else if wanted.DefaultTraffic {
		wanted.Addresses = append(wanted.Addresses, self.ownIpv6)
	}
	// the helper would end the tunnel over it
	if err := wanted.Check(); err != nil {
		return nil, fmt.Errorf("ur's tunnel helper takes no such tunnel: %w", err)
	}
	wire, err := tunhelper.Encode(&wanted)
	if err != nil {
		return nil, err
	}
	timeout := self.system.settings.PlatformTimeout
	self.conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := self.conn.Write(wire); err != nil {
		return nil, errUrTunHelperLost
	}
	select {
	case done := <-self.dones:
		for _, refusal := range done.Refused {
			// another account's tunnel may have taken the tunnel's own address since this one chose it: the next ask, which
			// the tun's next sync brings, has another
			if refusal.What == tunhelper.ChangeAddress && refusal.Errno == int(unix.EADDRINUSE) {
				ownIpv4, ownIpv6 := self.system.ownAddresses()
				if refusal.Ipv6 {
					self.ownIpv6 = ownIpv6
				} else {
					self.ownIpv4 = ownIpv4
				}
			}
		}
		if 0 < done.FailedCount {
			return done, fmt.Errorf("macOS refused %s", done.Why())
		}
		return done, nil
	case <-self.lost:
		return nil, errUrTunHelperLost
	case <-time.After(timeout):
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

// Answers the routes that another interface has, those the helper takes none of among them. The helper says how many it
// left, and the table, which needs no root, which ones: those that are not on the tunnel and that another interface has,
// or a range around them.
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
	table := []urTunDarwinRoute{}
	if 0 < done.LeftCount {
		held, tableErr := self.system.kernel.Routes()
		if tableErr != nil {
			err = errors.Join(err, fmt.Errorf("the routes did not read (%v)", tableErr))
		}
		table = held
	}
	conflicts := []netip.Prefix{}
	for _, route := range routes {
		if !tunhelper.RouteAllowed(route) || urTunDarwinHeldByOther(table, route, self.index) {
			conflicts = append(conflicts, route)
		}
	}
	return conflicts, err
}

// Whether table has route not through ownIndex, but through another interface, by itself or in a range around it. A
// default route, one for the sockets of a single interface and a cached entry hold nothing.
func urTunDarwinHeldByOther(table []urTunDarwinRoute, route netip.Prefix, ownIndex int) bool {
	other := false
	for _, held := range table {
		if !held.dst.IsValid() || held.dst.Bits() == 0 || held.flags&unix.RTF_UP == 0 ||
			held.flags&(unix.RTF_IFSCOPE|urTunDarwinCachedRouteFlags) != 0 {
			continue
		}
		if held.index == ownIndex {
			if held.dst == route {
				return false
			}
			continue
		}
		other = other || held.dst.Bits() <= route.Bits() && held.dst.Contains(route.Addr())
	}
	return other
}

// Answers the step a person takes for the zones the helper takes none of, or that another program's file has.
func (self *urTunHelperInterface) SetResolver(resolver netip.Addr, zones []string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !resolver.IsValid() {
		zones = nil
	}
	allowedZones := []string{}
	for _, zone := range zones {
		if name, ok := urTunZoneName(zone, self.system.settings); ok && tunhelper.ZoneAllowed(name) &&
			tunhelper.AddressAllowed(resolver) {
			allowedZones = append(allowedZones, name)
		}
	}
	self.wanted.Zones, self.wanted.Resolver = allowedZones, resolver
	if len(allowedZones) == 0 {
		self.wanted.Resolver = netip.Addr{}
	}
	done, err := self.askWithLock()
	if done == nil || done.Names && len(allowedZones) == len(zones) {
		return "", err
	}
	return urTunDarwinResolverStep(resolver, zones), err
}

// Asks for default traffic, connect's sockets bound first, or for none, and lets them go after. As
// urTunDarwinInterface's, it answers whether the default route rides the tunnel, and why not where it was asked for.
func (self *urTunHelperInterface) SetExits(exits bool) (bool, error) {
	rebound, on, err := func() (bool, bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		wasOn := self.wanted.DefaultTraffic
		off := func(reason error) (bool, bool, error) {
			self.wanted.DefaultTraffic = false
			done, err := self.askWithLock()
			if done != nil && 0 < done.FailedCount {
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
		table, err := self.system.kernel.Routes()
		if err != nil {
			return off(fmt.Errorf("the routes did not read (%v)", err))
		}
		default4, default6 := urTunDarwinDefaultRoutes(table, self.index)
		if default4.index == 0 {
			return off(errUrTunExitsNoDefault)
		}
		if default6.index == 0 {
			default6.index = default4.index
		}
		rebound := self.bind(default4.index, default6.index)
		self.wanted.DefaultTraffic = true
		done, err := self.askWithLock()
		if done == nil {
			return false, false, err
		}
		switch done.DefaultTraffic {
		case tunhelper.DefaultOn:
			// what else was refused, SetCarved asks for again and answers
			return rebound || !wasOn, true, nil
		case tunhelper.DefaultNoDefaultRoute:
			return off(errUrTunExitsNoDefault)
		case tunhelper.DefaultHalfInUse:
			return off(errUrTunExitsHalfInUse)
		}
		why := done.Why()
		if why == "" {
			why = "the default route"
		}
		return off(fmt.Errorf("macOS refused %s", why))
	}()
	if rebound {
		// a socket made before the binding takes the tunnel's way: connect's transports dial again, bound
		self.system.networkChanged()
	}
	return on, err
}

// Binds connect's sockets to come to the two interfaces, or to none, and answers whether that is a change.
func (self *urTunHelperInterface) bind(index4 int, index6 int) bool {
	if self.boundIndex4 == index4 && self.boundIndex6 == index6 {
		return false
	}
	self.system.setEgressInterface(uint32(index4), uint32(index6))
	self.boundIndex4, self.boundIndex6 = index4, index6
	return true
}

// The addresses that keep the host's own way while default traffic rides the tunnel.
func (self *urTunHelperInterface) SetCarved(addresses []netip.Addr) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.wanted.Keep = urTunCarvedHostAddrs(addresses)
	if !self.wanted.DefaultTraffic {
		return nil
	}
	_, err := self.askWithLock()
	return err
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

// Ends the connection, waits until the helper took everything off, and closes the device, which the kernel destroys.
func (self *urTunHelperInterface) Close() error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		self.closed = true
		self.conn.CloseWrite()
		select {
		case <-self.lost:
		case <-time.After(self.system.settings.PlatformTimeout):
		}
		self.conn.Close()
		self.bind(0, 0)
	}()
	err := self.device.Close()
	<-self.eventsDone
	return err
}
