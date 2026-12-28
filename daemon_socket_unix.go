//go:build !js && (!ios || macos) && !android && !windows && !ios_extension

// The daemon's socket on Unix (§5.9): $XDG_RUNTIME_DIR/ur/<i>.sock on Linux, or under the login's own directory where
// that isn't set, and on macOS under DARWIN_USER_TEMP_DIR,
// $TMPDIR, within the 104-byte sun_path. A path that would not fit, or a system with neither directory, falls back to
// /tmp/ur-<uid>/<i>.sock. The socket's directory is 0700 and the caller's own, and a directory another user owns or
// opened wider is refused rather than used, since the peer check alone would not stop another user's listener
// standing in the path (LOCAL_PEERCRED in a 0700 directory, §5.8).
//
// The daemon client dials through this file, so it is on every Unix desktop the client is, gomobile's macOS slices
// included: their binding step type-checks it with GOOS=ios and the macos tag, and their archives compile it with
// GOOS=darwin, the build whose runtime.GOOS picks the path (§18.10's tags; owner decisions 493, 554).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
)

// The most bytes of a socket path, sun_path less its NUL: 104 on macOS (§5.9), 108 on Linux.
func daemonSunPathMaxByteCount(goos string) int {
	if goos == "linux" {
		return 107
	}
	return 103
}

// §5.9's socket path for the instance on this system.
func DaemonSocketPath(instance string) (string, error) {
	return daemonSocketPathFor(instance, runtime.GOOS, daemonSocketEnvironment, os.Getuid())
}

// os.Getenv, and for an XDG_RUNTIME_DIR that isn't set the directory a login made for this user, where one stands: a
// command from cron or a shell without a login then finds the daemon that the login's unit started. One that is set is
// taken as it is, so whoever sets it keeps to a socket of their own.
func daemonSocketEnvironment(name string) string {
	value := os.Getenv(name)
	if name == "XDG_RUNTIME_DIR" && value == "" && runtime.GOOS == "linux" {
		return daemonLoginRuntimeDirectory("/run/user", os.Getuid())
	}
	return value
}

// uid's directory under base, "" where none stands that is theirs alone.
func daemonLoginRuntimeDirectory(base string, uid int) string {
	directory := filepath.Join(base, strconv.Itoa(uid))
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return ""
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || int(stat.Uid) != uid {
		return ""
	}
	return directory
}

// The variable DaemonSocketPath reads here, as NAME=value, for a process that runs in a cleaned environment and dials
// this one's daemon: a mount's git hook. None where this process holds none, so both take the fallback.
func DaemonSocketEnvironment() []string {
	return daemonSocketEnvironmentFor(runtime.GOOS, os.Getenv)
}

// DaemonSocketEnvironment with its system as arguments, for a test.
func daemonSocketEnvironmentFor(goos string, getEnvironment func(string) string) []string {
	name := daemonSocketVariable(goos)
	if value := getEnvironment(name); value != "" {
		return []string{name + "=" + value}
	}
	return nil
}

// The variable that names the directory a daemon's socket is under on goos.
func daemonSocketVariable(goos string) string {
	if goos == "darwin" {
		return "TMPDIR"
	}
	return "XDG_RUNTIME_DIR"
}

// DaemonSocketPath with its system as arguments, for a test.
func daemonSocketPathFor(instance string, goos string, getEnvironment func(string) string, uid int) (string, error) {
	if !isSidecarInstanceName(instance) {
		return "", errInvalidInstanceName
	}
	name := instance + ".sock"
	fallback := filepath.Join("/tmp", "ur-"+strconv.Itoa(uid), name)
	base := getEnvironment(daemonSocketVariable(goos))
	if base == "" || !filepath.IsAbs(base) {
		return fallback, nil
	}
	socketPath := filepath.Join(base, "ur", name)
	if daemonSunPathMaxByteCount(goos) < len(socketPath) {
		return fallback, nil
	}
	return socketPath, nil
}

// Makes the socket's directory 0700, or checks the one there is the caller's and 0700.
func prepareDaemonSocketDirectory(directory string) error {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("the socket directory is not a directory")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && int(stat.Uid) != os.Getuid() {
		return fmt.Errorf("the socket directory belongs to another user")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("the socket directory is open to other users")
	}
	return nil
}

// Listens on socketPath, removing a socket a killed daemon left. The caller holds the instance's lock, so no live
// daemon owns the path. The room for what a client leaves unread is the client's to ask for here (startDaemonClient).
func listenDaemon(socketPath string, settings *SidecarLocalSettings) (net.Listener, error) {
	if daemonSunPathMaxByteCount(runtime.GOOS) < len(socketPath) {
		return nil, fmt.Errorf("the socket path is past sun_path's %d bytes", daemonSunPathMaxByteCount(runtime.GOOS))
	}
	if err := prepareDaemonSocketDirectory(filepath.Dir(socketPath)); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("something other than a socket is at the socket's path")
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if unixListener, ok := listener.(*net.UnixListener); ok {
		// the daemon removes its own socket when it stops
		unixListener.SetUnlinkOnClose(true)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

// Dials the daemon's socket, which the caller's own user must own: under /tmp's fallback another user could stand a
// listener of theirs at the path, and a caller hands the daemon credentials. A container's socket has an owner the
// container does not map, and its bind is what vouches for it.
func dialDaemon(ctx context.Context, socketPath string, container bool) (net.Conn, error) {
	if !container {
		if err := checkDaemonSocketOwner(socketPath, daemonCallerUid()); err != nil {
			return nil, err
		}
	}
	dialer := &net.Dialer{}
	return dialer.DialContext(ctx, "unix", socketPath)
}

// The caller's own user, a var for tests.
var daemonCallerUid = os.Getuid

// ErrDaemonSocketOwner where socketPath is another user's than uid. One that is not there is the dial's to say.
func checkDaemonSocketOwner(socketPath string, uid int) error {
	if info, err := os.Lstat(socketPath); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && int(stat.Uid) != uid {
			return ErrDaemonSocketOwner
		}
	}
	return nil
}
