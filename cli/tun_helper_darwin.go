//go:build darwin

// The helper's half of ur tun on macOS (tun_helper.go; §17.11.1), for a daemon that runs as the person: launchd's socket,
// and the utun's descriptor, on which this daemon reads and writes the packets. A daemon that is root opens its own, as
// before (tun_darwin.go).

package cli

import (
	"errors"
	"fmt"
	"os"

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

var _ urTunExitsWatchSystem = (*urTunHelperSystem)(nil)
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

// Use the same helper for every full tunnel. A privileged daemon can
// still connect just its own devices when the helper is absent.
func (self *urTunHelperSystem) Open(name string, mtu int) (urTunInterface, error) {
	if mtu != tunhelper.Mtu {
		return nil, fmt.Errorf("ur's tunnel helper opens a tunnel of MTU %d, not %d", tunhelper.Mtu, mtu)
	}
	conn, welcome, file, err := urTunHelperCall(self.socketPath, true, self.settings.PlatformTimeout)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ECONNREFUSED) {
		if self.privileged() {
			opened, openErr := self.urTunDarwinSystem.Open(name, mtu)
			if openErr != nil {
				return nil, openErr
			}
			direct := opened.(*urTunDarwinInterface)
			direct.deviceOnly = true
			return direct, nil
		}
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
	utun := &urTunHelperUtun{Device: device, eventsDone: make(chan struct{})}
	go func() {
		defer close(utun.eventsDone)
		for range device.Events() {
		}
	}()
	return newUrTunHelperInterface(&urTunHelperHost{
		build:    welcome.Build,
		settings: self.settings,
		name:     "macOS",
		defaultInterfaces: func(string) (uint32, uint32, error) {
			table, err := self.kernel.Routes()
			if err != nil {
				return 0, 0, err
			}
			default4, default6 := urTunDarwinDefaultRoutes(table, index)
			return uint32(default4.index), uint32(default6.index), nil
		},
		heldRoutes: func(string) ([]urTunHeldRoute, error) {
			table, err := self.kernel.Routes()
			held := []urTunHeldRoute{}
			for _, route := range table {
				// one for the sockets of a single interface and a cached entry hold nothing
				if route.dst.IsValid() && 0 < route.dst.Bits() && route.flags&unix.RTF_UP != 0 &&
					route.flags&(unix.RTF_IFSCOPE|urTunDarwinCachedRouteFlags) == 0 {
					held = append(held, urTunHeldRoute{to: route.dst, own: route.index == index})
				}
			}
			return held, err
		},
		setEgressInterface: self.setEgressInterface,
		networkChanged:     self.networkChanged,
		ownAddresses:       self.ownAddresses,
		resolverStep:       urTunDarwinResolverStep,
	}, &urTunHelperSocket{conn: conn, writeTimeout: self.settings.PlatformTimeout}, utun, welcome.Device), nil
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

// The utun on the descriptor that the helper handed over.
type urTunHelperUtun struct {
	tun.Device
	eventsDone chan struct{}
}

// As urTunDarwinInterface's.
func (self *urTunHelperUtun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < urTunDarwinFamilyByteCount {
		return 0, fmt.Errorf("a utun read needs %d bytes in front of each packet", urTunDarwinFamilyByteCount)
	}
	return self.Device.Read(bufs, sizes, offset)
}

// Closes the device, which the kernel destroys.
func (self *urTunHelperUtun) Close() error {
	err := self.Device.Close()
	<-self.eventsDone
	return err
}
