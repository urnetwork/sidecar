//go:build darwin

// The helper's half of ur tun on macOS (tun_helper.go; §17.11.1), for a daemon that runs as the person: launchd's socket,
// and the utun's descriptor, on which this daemon reads and writes the packets. A daemon that is root opens its own, as
// before (tun_darwin.go).

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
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
	utun := &urTunHelperUtun{Device: device, eventsDone: make(chan struct{})}
	go func() {
		defer close(utun.eventsDone)
		for range device.Events() {
		}
	}()
	return newUrTunHelperInterface(&urTunHelperHost{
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

// The connection to a helper that opened a utun.
type urTunHelperSocket struct {
	conn         *net.UnixConn
	writeTimeout time.Duration
}

func (self *urTunHelperSocket) send(wanted any) error {
	wire, err := tunhelper.Encode(wanted)
	if err != nil {
		return err
	}
	self.conn.SetWriteDeadline(time.Now().Add(self.writeTimeout))
	_, err = self.conn.Write(wire)
	return err
}

func (self *urTunHelperSocket) next(done any) error {
	return tunhelper.Read(self.conn, done)
}

// The helper takes everything off when the connection ends, and then ends it from its side.
func (self *urTunHelperSocket) finish() error {
	return self.conn.CloseWrite()
}

func (self *urTunHelperSocket) Close() error {
	return self.conn.Close()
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
