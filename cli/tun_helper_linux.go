//go:build linux

// The helper's half of ur tun on Linux with systemd (tun_helper.go; §17.11.1), for a daemon that runs as the person: the
// person's socket, and the tun's descriptor, on which this daemon reads and writes the packets. A daemon with
// CAP_NET_ADMIN opens its own, as before (tun_linux.go), and so does every daemon where systemd doesn't run, or says what
// it needs.
//
//	sockets  the daemon's own can't carry a mark, which takes CAP_NET_ADMIN: they are bound to the default route's
//	         interface instead (connect.SetEgressInterfaceIndex), whose lookups skip the tun's route in ur's table and
//	         meet the main table's
//	held     default traffic stays off where the kernel binds no socket without a right, before 5.7, and where a strict
//	         reverse path filter would drop the answers

package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tunhelper"
)

// What a daemon with no right to a tunnel says where systemd can start the helper.
const urTunLinuxHelperText = "ur tun needs its helper on Linux, since only root may open a tunnel there, and ur runs as " +
	"you: at a terminal, " + urTunHelperRefusal + ". ur bridge works without a tunnel"

var errUrTunExitsNoBinding = errors.New("this kernel lets only root bind a socket to an interface, which Linux 5.7 and " +
	"later let everybody: ur's own connections could not go round the tunnel")

// The helper has one table for default traffic, which one tunnel of all has at a time, and leaves it to another VPN that
// has it.
var errUrTunExitsTaken = errors.New("another account's ur tun, or another VPN, carries this computer's default traffic already")

// Where systemd listens for the person uid.
func urTunHelperSocketPath(uid int) string {
	return fmt.Sprintf("/run/ur-tun-helper/%d.sock", uid)
}

// Whether systemd runs this computer, as sd_booted(3) asks.
func urTunHelperSystemd() bool {
	_, err := os.Lstat("/run/systemd/system")
	return err == nil
}

// Linux' half of ur tun, whichever way its tunnel opens. All that only reads is urTunLinuxSystem's own.
type urTunHelperSystem struct {
	*urTunLinuxSystem
	// Whether this daemon opens a tunnel by itself, or can't be helped.
	privileged func() bool
	socketPath string
	device     func(file *os.File) (tun.Device, error)
	// Binds connect's sockets to two interfaces, 0 for none.
	setEgressInterface func(index4 uint32, index6 uint32)
	// Whether the kernel lets this daemon bind a socket to the interface.
	mayBind func(index int) bool
}

var _ urTunExitsWatchSystem = (*urTunHelperSystem)(nil)
var _ urTunPastEndSystem = (*urTunHelperSystem)(nil)

func newUrTunHelperSystem(settings *urTunSettings, log sidecar.Logger) urTunSystem {
	return &urTunHelperSystem{
		urTunLinuxSystem:   newUrTunLinuxSystem(settings, log).(*urTunLinuxSystem),
		privileged:         func() bool { return urTunLinuxNetAdmin() || !urTunHelperSystemd() },
		socketPath:         urTunHelperSocketPath(os.Getuid()),
		device:             urTunHelperDeviceOf,
		setEgressInterface: connect.SetEgressInterfaceIndex,
		mayBind:            urTunHelperMayBind,
	}
}

// Whether the daemon holds CAP_NET_ADMIN, in effect or only permitted (urTunLinuxRaiseNetAdmin).
func urTunLinuxNetAdmin() bool {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	sets := [2]unix.CapUserData{}
	if err := unix.Capget(&header, &sets[0]); err != nil {
		return os.Geteuid() == 0
	}
	return sets[unix.CAP_NET_ADMIN/32].Permitted&(1<<(unix.CAP_NET_ADMIN%32)) != 0
}

// wireguard's device on the descriptor that the helper handed over. It asks for no event of the interface's, which the
// helper alone changes.
func urTunHelperDeviceOf(file *os.File) (tun.Device, error) {
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	// fd is the device's from here on, also where this fails
	device, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, err
	}
	file.Close()
	return device, nil
}

func urTunHelperMayBind(index int) bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, index) == nil
}

// Use the same helper for every full tunnel. A privileged daemon can
// still connect just its own devices when the helper is absent.
func (self *urTunHelperSystem) Open(name string, mtu int) (urTunInterface, error) {
	if mtu != tunhelper.Mtu {
		return nil, fmt.Errorf("ur's tunnel helper opens a tunnel of MTU %d, not %d", tunhelper.Mtu, mtu)
	}
	conn, welcome, file, err := urTunHelperCall(self.socketPath, true, self.settings.PlatformTimeout)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ECONNREFUSED) {
		if self.privileged() {
			opened, openErr := self.urTunLinuxSystem.Open(name, mtu)
			if openErr != nil {
				return nil, openErr
			}
			direct := opened.(*urTunLinuxInterface)
			direct.deviceOnly = true
			return direct, nil
		}
		return nil, &urTunPrivilegeError{text: urTunLinuxHelperText}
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
	return &urTunHelperLinuxInterface{newUrTunHelperInterface(&urTunHelperHost{
		build:              welcome.Build,
		settings:           self.settings,
		name:               "Linux",
		defaultInterfaces:  self.defaultInterfaces,
		heldRoutes:         self.heldRoutes,
		hold:               self.holdExits,
		inUse:              errUrTunExitsTaken,
		setEgressInterface: self.setEgressInterface,
		networkChanged:     self.networkChanged,
		resolverStep: func(resolver netip.Addr, zones []string) string {
			return urTunResolverStep(welcome.Device, resolver, zones)
		},
	}, &urTunHelperSocket{conn: conn, writeTimeout: self.settings.PlatformTimeout}, device, welcome.Device)}, nil
}

// Has the helper take off what a tunnel that died left, which it does whenever it is called.
func (self *urTunHelperSystem) ClearPastEnd(name string) {
	if self.privileged() {
		return
	}
	if conn, _, _, err := urTunHelperCall(self.socketPath, false, self.settings.PlatformTimeout); err == nil {
		conn.Close()
	}
}

// The interface of the host's own IPv4 default route, of the least metric, but device's. It is IPv6's as well: a socket
// for both families has one binding, and IPv4's way is the one that connect needs.
func (self *urTunHelperSystem) defaultInterfaces(device string) (uint32, uint32, error) {
	routes, err := self.routes(unix.AF_INET)
	if err != nil {
		return 0, 0, err
	}
	index := urTunLinuxDefaultIndex(routes, urTunLinuxIndex(device))
	return uint32(index), uint32(index), nil
}

// Every table's but those of the computer's own addresses and of default traffic, as the helper looks at them.
func (self *urTunHelperSystem) heldRoutes(device string) ([]urTunHeldRoute, error) {
	routes, err := self.routes(unix.AF_UNSPEC)
	index := urTunLinuxIndex(device)
	held := []urTunHeldRoute{}
	for _, route := range routes {
		if route.table != unix.RT_TABLE_LOCAL && route.table != self.settings.ExitsTable && route.routeType == unix.RTN_UNICAST && 0 < route.dst.Bits() {
			held = append(held, urTunHeldRoute{to: route.dst, own: slices.Contains(route.oifs, index)})
		}
	}
	return held, err
}

// The interface that the main table's IPv4 default route of the least metric leaves by, but ownIndex, 0 for none.
func urTunLinuxDefaultIndex(routes []urTunLinuxRoute, ownIndex int) int {
	index, priority := 0, uint32(0)
	for _, route := range routes {
		if route.family != unix.AF_INET || route.table != unix.RT_TABLE_MAIN || route.routeType != unix.RTN_UNICAST || route.dst.Bits() != 0 {
			continue
		}
		for _, oif := range route.oifs {
			if oif != 0 && oif != ownIndex && (index == 0 || route.priority < priority) {
				index, priority = oif, route.priority
			}
		}
	}
	return index
}

// Why default traffic has to stay off the tunnel while the daemon's own sockets go by the interface at index.
func (self *urTunHelperSystem) holdExits(index uint32) error {
	if !self.mayBind(int(index)) {
		return errUrTunExitsNoBinding
	}
	return self.strictReversePath([]int{int(index)})
}

var _ urTunMdnsInterface = (*urTunHelperLinuxInterface)(nil)

// The tunnel on Linux, whose link the system's resolver may search.
type urTunHelperLinuxInterface struct {
	*urTunHelperInterface
}

// Turns systemd-resolved's mDNS on the tunnel's link on or off (urTunMdnsInterface).
func (self *urTunHelperLinuxInterface) SetMulticastDns(on bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.wanted.Mdns = on
	_, err := self.askWithLock()
	return err
}
