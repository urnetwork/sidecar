//go:build linux && !android

// The Linux stores (§5.9): on a desktop, U's wrap in the Secret Service over the session D-Bus (keychain_dbus.go); on a
// headless host, the pass, else a 0600 key file with a warning in `ur status`. A host with no session bus, or no Secret
// Service that can keep an item, is headless. keychain_noted.go keeps the two apart: once one holds the wrap, a start
// that doesn't reach it, a service that stops answering and a closed collection are Locked, never Absent (D-CORE-15).
//
// The bus is this user's or none (owner decision 1133). It is the one the process was started with, else the one in the
// session's runtime directory, else the one at its usual place, /run/user/<uid>/bus. A directory and its socket must
// belong to the effective uid and be no links. Either way the process at the other end must run as that uid, so under
// sudo or su ur never reads the calling person's keyring.

package cli

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar"
)

// The user's Secret Service, or errNoSecretService on a host without one. The connection ends with ctx. The bus is looked
// for each time, since a desktop's session may start after the daemon.
func connectSecretService(ctx context.Context) (secretServiceConnection, error) {
	uid := os.Geteuid()
	return connectSecretServiceAt(ctx, sessionBusPaths(os.Getenv, "/run/user", uid), uid)
}

// The sockets a session bus of uid's may be at, as the process's environment has them, else the user's own bus, which a
// shell over ssh names in none.
func sessionBusPaths(getenv func(name string) string, runtimeDirectory string, uid int) []string {
	address := getenv("DBUS_SESSION_BUS_ADDRESS")
	if directory := getenv("XDG_RUNTIME_DIR"); address == "" && directory != "" {
		if paths := userBusPaths(directory, uid); 0 < len(paths) {
			return paths
		}
	}
	return secretServiceBusPaths(address, runtimeDirectory, uid)
}

// The sockets a session bus of uid's may be at, abstract ones with an "@": those address names, else the user's own bus.
func secretServiceBusPaths(address string, runtimeDirectory string, uid int) []string {
	if address != "" {
		return unixBusPaths(address)
	}
	return userBusPaths(filepath.Join(runtimeDirectory, strconv.Itoa(uid)), uid)
}

// The bus in one user's runtime directory, none where it or its socket isn't uid's own.
func userBusPaths(directory string, uid int) []string {
	path := filepath.Join(directory, "bus")
	if !ownedBy(directory, uid, fs.ModeDir) || !ownedBy(path, uid, fs.ModeSocket) {
		return nil
	}
	return []string{path}
}

// Whether path is uid's and of this type, a link being neither a directory nor a socket.
func ownedBy(path string, uid int, fileType fs.FileMode) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Type() != fileType {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == uid
}

// The unix sockets of a D-Bus address (D-Bus specification, "Server Addresses"). No other transport names its peer.
func unixBusPaths(address string) []string {
	paths := []string{}
	for _, server := range strings.Split(address, ";") {
		keys, ok := strings.CutPrefix(server, "unix:")
		if !ok {
			continue
		}
		for _, pair := range strings.Split(keys, ",") {
			key, escaped, _ := strings.Cut(pair, "=")
			value, err := url.PathUnescape(escaped)
			if err != nil || value == "" {
				continue
			}
			switch key {
			case "path":
				paths = append(paths, value)
			case "abstract":
				paths = append(paths, "@"+value)
			}
		}
	}
	return paths
}

// connectSecretService over the first of paths that uid's own bus answers at.
func connectSecretServiceAt(ctx context.Context, paths []string, uid int) (secretServiceConnection, error) {
	socket := dialBus(ctx, paths, uid)
	if socket == nil {
		return nil, errNoSecretService
	}
	conn, err := dbus.ConnectUnix(socket, dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	service, err := newDbusSecretService(conn)
	if err != nil {
		return nil, err
	}
	return service, nil
}

// The first of paths with a process of uid's at the other end, nil for none.
func dialBus(ctx context.Context, paths []string, uid int) *net.UnixConn {
	dialer := &net.Dialer{}
	for _, path := range paths {
		socket, err := dialer.DialContext(ctx, "unix", path)
		if err != nil {
			continue
		}
		if unixSocket, ok := socket.(*net.UnixConn); ok && checkBusPeer(unixSocket, uid) == nil {
			return unixSocket
		}
		socket.Close()
	}
	return nil
}

// Refuses a bus that another user runs, or whose user can't be read.
func checkBusPeer(socket *net.UnixConn, uid int) error {
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if peerErr != nil {
		return peerErr
	}
	if int(peer.Uid) != uid {
		return errors.New("the session bus is another user's")
	}
	return nil
}

// The Secret Service on a desktop, and a key file on a headless host (keychain_noted.go).
func newOsKeyStore(args *osKeyStoreArgs) (sidecar.SidecarKeyStore, osKeyStoreKind, error) {
	store := newNotedKeyStore(args.Log, &osKeyStoreDirectory{directory: args.Directory}, args.OperationTimeout, connectSecretService)
	kind, _ := store.standing()
	return store, kind, nil
}
