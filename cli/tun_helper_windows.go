//go:build windows

// The helper's half of ur tun on Windows (tun_helper.go; §17.11.1), for a daemon without an administrator's rights: the
// person's service, which this daemon may start, and its pipe, over which the messages and the packets go. A daemon that
// has an administrator's rights opens its own adapter, as before (tun_windows.go).
//
// The pipe's name lies where only an administrator may make a pipe, so who answers there is the service, or one who had
// the computer already. It learns no more of ur than its account all the same (SECURITY_IDENTIFICATION).

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	urTunHelperPipePrefix    = `\\.\pipe\ProtectedPrefix\Administrators\ur-tun-helper\`
	urTunHelperServicePrefix = "ur-tun-helper-"
)

// Why the helper can't be called.
var (
	errUrTunHelperMissing = errors.New("ur's tunnel helper isn't installed")
	errUrTunHelperOff     = errors.New("Windows' list of services has ur's tunnel helper turned off")
)

var _ urTunExitsWatchSystem = (*urTunHelperSystem)(nil)
var _ urTunPastEndSystem = (*urTunHelperSystem)(nil)

// Windows' half of ur tun, whichever way its tunnel opens. All that only reads is urTunWindowsSystem's own.
type urTunHelperSystem struct {
	*urTunWindowsSystem
	// Whether this daemon may open a tunnel by itself.
	privileged func() bool
	// Whose service it calls.
	sid string
}

func newUrTunHelperSystem(settings *urTunSettings, log sidecar.Logger) urTunSystem {
	return &urTunHelperSystem{
		urTunWindowsSystem: newUrTunWindowsSystem(settings, log).(*urTunWindowsSystem),
		privileged:         urTunHelperElevated,
		sid:                urTunHelperSid(),
	}
}

// Whether this process has an administrator's rights.
func urTunHelperElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// The SID of the account this process runs as, "" where it doesn't read.
func urTunHelperSid() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	return user.User.Sid.String()
}

// Opens the service of the person sid, for access.
func urTunHelperService(sid string, access uint32) (windows.Handle, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(manager)
	name, err := windows.UTF16PtrFromString(urTunHelperServicePrefix + sid)
	if err != nil {
		return 0, err
	}
	return windows.OpenService(manager, name, access)
}

// Has Windows start the service of the person sid, where it doesn't run.
func urTunHelperStart(sid string) error {
	service, err := urTunHelperService(sid, windows.SERVICE_START)
	if err == nil {
		defer windows.CloseServiceHandle(service)
		err = windows.StartService(service, 0, nil)
	}
	switch {
	case err == nil, errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING):
		return nil
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST), errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE):
		return errUrTunHelperMissing
	case errors.Is(err, windows.ERROR_SERVICE_DISABLED):
		return errUrTunHelperOff
	}
	return fmt.Errorf("Windows didn't start ur's tunnel helper: %w", err)
}

// Opens the pipe of the person sid's service, which it starts where nothing listens yet.
func urTunHelperDial(sid string, settings *urTunSettings) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(urTunHelperPipePrefix + sid)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(settings.HelperOpenTimeout); ; time.Sleep(settings.HelperDialInterval) {
		handle, err := windows.CreateFile(name, windows.FILE_GENERIC_READ|windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES,
			0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		switch {
		case err == nil:
			return os.NewFile(uintptr(handle), "ur's tunnel helper"), nil
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
			// it doesn't run, or is just ending, and then a later try starts it
			if err := urTunHelperStart(sid); err != nil {
				return nil, err
			}
		case !errors.Is(err, windows.ERROR_PIPE_BUSY):
			return nil, fmt.Errorf("the pipe of ur's tunnel helper didn't open: %w", err)
		}
		if deadline.Before(time.Now()) {
			return nil, fmt.Errorf("ur's tunnel helper did not answer: %w", err)
		}
	}
}

// Calls the helper of the person sid: its welcome, and the packets of the tunnel where open asks for one.
func urTunHelperCall(sid string, open bool, settings *urTunSettings) (*urTunHelperPackets, *tunhelper.Welcome, error) {
	pipe, err := urTunHelperDial(sid, settings)
	if err != nil {
		return nil, nil, err
	}
	reader, welcome := bufio.NewReaderSize(pipe, tunhelper.FrameMaxByteCount), &tunhelper.Welcome{}
	packets := newUrTunHelperPackets(pipe, reader, settings)
	// Wintun installs its driver for the first adapter of a computer
	pipe.SetReadDeadline(time.Now().Add(settings.HelperOpenTimeout))
	err = packets.send(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: open})
	if err == nil {
		err = tunhelper.Read(reader, welcome)
	}
	if err != nil {
		packets.Close()
		return nil, nil, fmt.Errorf("ur's tunnel helper did not answer: %w", err)
	}
	if open && welcome.Device == "" {
		packets.Close()
		if welcome.Errno == 0 {
			return nil, nil, errors.New("ur's tunnel helper opened no tunnel: its log says why")
		}
		return nil, nil, fmt.Errorf("Windows opened no tunnel: %w", windows.Errno(welcome.Errno))
	}
	if open && welcome.Build < tunhelper.OldestBuild {
		packets.Close()
		return nil, nil, errUrTunHelperOld
	}
	pipe.SetReadDeadline(time.Time{})
	return packets, welcome, nil
}

// Use the same helper for every full tunnel. A privileged daemon can
// still connect just its own devices when the helper is absent.
func (self *urTunHelperSystem) Open(name string, mtu int) (urTunInterface, error) {
	if mtu != tunhelper.Mtu {
		return nil, fmt.Errorf("ur's tunnel helper opens a tunnel of MTU %d, not %d", tunhelper.Mtu, mtu)
	}
	packets, welcome, err := urTunHelperCall(self.sid, true, self.settings)
	if errors.Is(err, errUrTunHelperMissing) {
		if self.privileged() {
			opened, openErr := self.urTunWindowsSystem.Open(name, mtu)
			if openErr != nil {
				return nil, openErr
			}
			direct := opened.(*urTunWindowsInterface)
			direct.deviceOnly = true
			return direct, nil
		}
		return nil, &urTunPrivilegeError{text: urTunWindowsPrivilegeText}
	}
	if err != nil {
		return nil, err
	}
	return newUrTunHelperInterface(&urTunHelperHost{
		build:              welcome.Build,
		settings:           self.settings,
		name:               "Windows",
		defaultInterfaces:  self.defaultInterfaces,
		heldRoutes:         self.heldRoutes,
		setEgressInterface: self.setEgressInterface,
		networkChanged:     self.networkChanged,
		ownAddresses:       urTunOwnAddresses,
		resolverStep:       urTunWindowsResolverStep,
	}, packets, packets, welcome.Device), nil
}

// The computer's routes and adapters, and the number of the adapter named device, 0 where none is.
func (self *urTunHelperSystem) table(device string) ([]urTunWindowsRoute, []urTunWindowsAdapter, uint64, error) {
	table, err := self.ipHelper.Routes()
	if err != nil {
		return nil, nil, 0, err
	}
	adapters, err := self.ipHelper.Adapters()
	if err != nil {
		return nil, nil, 0, err
	}
	if own := self.adapterNamed(adapters, device); own != nil {
		return table, adapters, own.luid, nil
	}
	return table, adapters, 0, nil
}

func (self *urTunHelperSystem) heldRoutes(device string) ([]urTunHeldRoute, error) {
	table, _, luid, err := self.table(device)
	held := []urTunHeldRoute{}
	for _, route := range table {
		if 0 < route.dst.Bits() {
			held = append(held, urTunHeldRoute{to: route.dst, own: route.luid == luid})
		}
	}
	return held, err
}

func (self *urTunHelperSystem) defaultInterfaces(device string) (uint32, uint32, error) {
	table, adapters, luid, err := self.table(device)
	if err != nil {
		return 0, 0, err
	}
	_, index4 := urTunWindowsDefaultRoute(table, adapters, luid, true)
	_, index6 := urTunWindowsDefaultRoute(table, adapters, luid, false)
	return index4, index6, nil
}

// Has the helper take off what a tunnel that died left, which it does whenever its service starts.
func (self *urTunHelperSystem) ClearPastEnd(name string) {
	if self.privileged() {
		self.urTunWindowsSystem.ClearPastEnd(name)
		return
	}
	if packets, _, err := urTunHelperCall(self.sid, false, self.settings); err == nil {
		packets.Close()
	}
}
