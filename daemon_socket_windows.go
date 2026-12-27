//go:build windows

// The daemon's named pipe on Windows (§5.9): \\.\pipe\urnetwork-ur-<sid>-<i>, through go-winio, with a DACL that
// grants the user's SID alone, so no other account can open it (§5.8). The pipe carries the same hello and protocol
// as a Unix socket.

package sidecar

import (
	"context"
	"fmt"
	"math"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// The user's SID, as the pipe's name and DACL name it.
func daemonUserSid() (string, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

// None: the pipe's name needs nothing of the environment.
func DaemonSocketEnvironment() []string {
	return nil
}

// §5.9's pipe path for the instance.
func DaemonSocketPath(instance string) (string, error) {
	if !isSidecarInstanceName(instance) {
		return "", errInvalidInstanceName
	}
	sid, err := daemonUserSid()
	if err != nil {
		return "", err
	}
	return daemonPipePath(sid, instance), nil
}

// The pipe path of a user's instance.
func daemonPipePath(sid string, instance string) string {
	return `\\.\pipe\urnetwork-ur-` + sid + "-" + instance
}

// Listens on the pipe, its DACL granting the user's SID alone: protected (P), so no inherited entry widens it.
//
// The pipe keeps a whole hello and request that nobody has read yet. Without room of its own a write waits for the
// daemon's read, so a hook that leaves a daemon too busy to read within its time would take its event with it
// (DESIGN.md 16.7); the system holds memory only for what is unread, no more than the daemon itself reads of a request.
func listenDaemon(socketPath string, settings *SidecarLocalSettings) (net.Listener, error) {
	sid, err := daemonUserSid()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(socketPath, &winio.PipeConfig{
		SecurityDescriptor: fmt.Sprintf("D:P(A;;GA;;;%s)", sid),
		InputBufferSize:    int32(min(settings.HelloByteCount+settings.RequestByteCount, math.MaxInt32)),
	})
}

// Dials the daemon's pipe, which the caller's own user must own: any user may create a pipe of a name not in use, and a
// caller hands the daemon credentials. No container is Windows'.
func dialDaemon(ctx context.Context, socketPath string, container bool) (net.Conn, error) {
	conn, err := winio.DialPipeContext(ctx, socketPath)
	if err != nil {
		return nil, err
	}
	if err := checkDaemonPipeOwner(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// Whether the user, or the administrators' group, which owns what an elevated process of the user's makes, owns conn's
// pipe: ErrDaemonSocketOwner where neither does.
func checkDaemonPipeOwner(conn net.Conn) error {
	pipe, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return ErrDaemonSocketOwner
	}
	descriptor, err := windows.GetSecurityInfo(windows.Handle(pipe.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if owner == nil || !(owner.Equals(user.User.Sid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return ErrDaemonSocketOwner
	}
	return nil
}
