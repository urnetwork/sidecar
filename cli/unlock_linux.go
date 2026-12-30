//go:build linux

// Linux's unlock (unlock.go). polkit shows a text of the asker's only for root, so an unprivileged ur cannot have its
// prompt name the login by itself: ur-unlock (cli/ur-unlock), which the packages install and the system bus starts,
// asks polkit in ur's place and answers yes, no or why nobody was asked. ur takes the answer from root alone: from the
// one connection that holds the helper's name, once the bus says that root runs it, over the system bus's own socket
// and no address an environment names.
//
// Each asking has a connection of its own. Closing it takes the prompt from the screen, since polkit ends an asking
// whose subject left the bus.
//
// Where the helper is not installed, as with an AppImage or a Flatpak alone, every asking is refused.

package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/godbus/dbus/v5"

	"github.com/urnetwork/sidecar"
)

// The system bus's socket on every distribution the packages are for.
const linuxSystemBusAddress = "unix:path=/run/dbus/system_bus_socket"

// The helper's name, which is its interface too, and its object.
const (
	linuxUnlockName = "network.ur.Unlock1"
	linuxUnlockPath = "/network/ur/Unlock1"
)

// The helper's answers but yes, as refusals (cli/ur-unlock's constants).
var linuxUnlockReasons = map[string]sidecar.PersonUnlockReason{
	"no":         sidecar.PersonUnlockDeclined,
	"no_agent":   sidecar.PersonUnlockNoAgent,
	"never_asks": sidecar.PersonUnlockNeverAsks,
	"busy":       sidecar.PersonUnlockStillOpen,
	"failed":     sidecar.PersonUnlockFailed,
}

// The bus as one asking uses it.
type linuxUnlockBus interface {
	// Starts what holds name, and answers its one connection's own name. errLinuxUnlockAbsent when nothing can hold it.
	start(ctx context.Context, name string) (string, error)
	// The user who runs the connection of that name.
	user(ctx context.Context, connection string) (uint32, error)
	// The helper's Ask.
	ask(ctx context.Context, connection string, purpose string, name string, detail string) (string, error)
	Close() error
}

var errLinuxUnlockAbsent = errors.New("no helper is installed")

// The unlock over the packages' helper.
type linuxHelperUnlock struct {
	dial func(ctx context.Context) (linuxUnlockBus, error)
}

// See sidecar.PersonUnlock.
func (self *linuxHelperUnlock) Unlock(ctx context.Context, prompt *sidecar.PersonUnlockPrompt) error {
	bus, err := self.dial(ctx)
	if err != nil {
		return urUnlockRefusal(sidecar.PersonUnlockNotInstalled, err)
	}
	defer bus.Close()
	connection, err := bus.start(ctx, linuxUnlockName)
	switch {
	case errors.Is(err, errLinuxUnlockAbsent):
		return urUnlockRefusal(sidecar.PersonUnlockNotInstalled, nil)
	case err != nil:
		return urUnlockRefusal(sidecar.PersonUnlockFailed, err)
	}
	user, err := bus.user(ctx, connection)
	switch {
	case err != nil:
		return urUnlockRefusal(sidecar.PersonUnlockFailed, err)
	case user != 0:
		return urUnlockRefusal(sidecar.PersonUnlockNotInstalled, fmt.Errorf("user %d holds the helper's name", user))
	}
	name, detail := prompt.Site, prompt.Account
	switch prompt.Purpose {
	case sidecar.PersonUnlockDeviceLink:
		name, detail = prompt.Device, prompt.DeviceShortId
	case sidecar.PersonUnlockApprove, sidecar.PersonUnlockApproveOutside, sidecar.PersonUnlockApproveLasting, sidecar.PersonUnlockApproveLastingOutside,
		sidecar.PersonUnlockApproveKey, sidecar.PersonUnlockApproveKeyOutside, sidecar.PersonUnlockApproveStart, sidecar.PersonUnlockApproveStartOutside,
		sidecar.PersonUnlockMailReceive:
		name, detail = prompt.Act, prompt.Code+" "+prompt.Agent
	case sidecar.PersonUnlockFirstPass:
		name, detail = "", ""
	case sidecar.PersonUnlockRecoveryCode, sidecar.PersonUnlockNetworkStart, sidecar.PersonUnlockStorageMove, sidecar.PersonUnlockStorageHome, sidecar.PersonUnlockKeyAdd:
		name, detail = prompt.Network, ""
	case sidecar.PersonUnlockEnclaveRoot:
		name, detail = prompt.Device, strings.ReplaceAll(prompt.Network, "|", "?")+"|"+prompt.CommandWords()
	case sidecar.PersonUnlockAuthKey:
		name, detail = prompt.Network, strconv.Itoa(prompt.DeviceCount)
	case sidecar.PersonUnlockDeviceAdmit:
		name, detail = prompt.Network, cmp.Or(prompt.DeviceNumber, prompt.DeviceShortId)
	case sidecar.PersonUnlockTakeout, sidecar.PersonUnlockTakeoutLogins:
		name, detail = prompt.Network, strings.Trim(prompt.FolderPath(), "\"")
	case sidecar.PersonUnlockFillPassword, sidecar.PersonUnlockFillCode, sidecar.PersonUnlockFillPasskey,
		sidecar.PersonUnlockFillPasskeyNew, sidecar.PersonUnlockFillAddress:
		name, detail = prompt.Site, strings.ReplaceAll(prompt.Browser, "|", "?")+"|"+prompt.Account
	case sidecar.PersonUnlockPrivateValue, sidecar.PersonUnlockPrivateValueOutside:
		name, detail = prompt.Destination, strings.ReplaceAll(prompt.Value, "|", "?")+"|"+prompt.Agent
	case sidecar.PersonUnlockBrowserPair:
		name, detail = prompt.Network, prompt.Code+" "+prompt.Browser
	case sidecar.PersonUnlockStorageMoveWithout, sidecar.PersonUnlockRemovedDelete:
		name, detail = prompt.Device, ""
	case sidecar.PersonUnlockStorageMoveLeave:
		name, detail = prompt.Device, prompt.FolderWords()
	}
	answer, err := bus.ask(ctx, connection, string(prompt.Purpose), name, detail)
	switch {
	case ctx.Err() != nil:
		return urUnlockRefusal(sidecar.PersonUnlockEnded, nil)
	case err != nil:
		return urUnlockRefusal(sidecar.PersonUnlockFailed, err)
	case answer == "yes":
		return nil
	}
	if reason, ok := linuxUnlockReasons[answer]; ok {
		return urUnlockRefusal(reason, nil)
	}
	return urUnlockRefusal(sidecar.PersonUnlockFailed, errors.New("the helper answered what this ur does not know"))
}

// The system bus.
type linuxSystemBus struct {
	*dbus.Conn
}

// A connection to the system bus of its own.
func dialLinuxSystemBus(ctx context.Context) (linuxUnlockBus, error) {
	conn, err := dbus.Connect(linuxSystemBusAddress)
	if err != nil {
		return nil, err
	}
	return &linuxSystemBus{Conn: conn}, nil
}

// See linuxUnlockBus.
func (self *linuxSystemBus) start(ctx context.Context, name string) (string, error) {
	var started uint32
	err := self.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.StartServiceByName", 0, name, uint32(0)).Store(&started)
	var refusal dbus.Error
	if errors.As(err, &refusal) && refusal.Name == "org.freedesktop.DBus.Error.ServiceUnknown" {
		return "", errLinuxUnlockAbsent
	}
	if err != nil {
		return "", err
	}
	connection := ""
	err = self.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, name).Store(&connection)
	return connection, err
}

// See linuxUnlockBus.
func (self *linuxSystemBus) user(ctx context.Context, connection string) (uint32, error) {
	var user uint32
	err := self.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixUser", 0, connection).Store(&user)
	return user, err
}

// See linuxUnlockBus.
func (self *linuxSystemBus) ask(ctx context.Context, connection string, purpose string, name string, detail string) (string, error) {
	answer := ""
	err := self.Object(connection, linuxUnlockPath).CallWithContext(ctx, linuxUnlockName+".Ask", 0, purpose, name, detail).Store(&answer)
	return answer, err
}

// Whether the helper is installed: the bus can start it, or it runs. Nobody is asked, and nothing starts. Through a
// Flatpak's bus too, once its manifest names the helper.
func linuxUnlockInstalled(ctx context.Context) (bool, error) {
	conn, err := dbus.Connect(linuxSystemBusAddress)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	names := []string{}
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.ListActivatableNames", 0).Store(&names); err != nil {
		return false, err
	}
	if slices.Contains(names, linuxUnlockName) {
		return true, nil
	}
	running := false
	err = conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, linuxUnlockName).Store(&running)
	return running, err
}

func init() {
	sidecar.RegisterLinuxUnlockLook(linuxUnlockInstalled)
}

// This system's unlock.
func urPlatformPersonUnlock(log sidecar.Logger) sidecar.PersonUnlock {
	return &linuxHelperUnlock{dial: dialLinuxSystemBus}
}
