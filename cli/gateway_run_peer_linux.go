// The far end of a runner's connection on Linux (gateway_run_peer.go): the client socket in the kernel's tcp or tcp6
// table, its local address the connection's remote one, then the process of this user holding its inode. The table is
// the calling thread's own: /proc/net is the first thread's, which may be in another network (gateway_holder_linux.go
// reads it so too).

package cli

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/urnetwork/sidecar"
)

// The lookup over settings' bounds.
func urGatewayRunPeer(settings *sidecar.GatewaySettings) func(conn net.Conn) (int, error) {
	return func(conn net.Conn) (int, error) {
		ctx, cancel := context.WithTimeout(context.Background(), settings.HolderLookupTimeout)
		defer cancel()
		inode := ""
		for _, table := range []string{"/proc/thread-self/net/tcp", "/proc/thread-self/net/tcp6"} {
			file, err := os.Open(table)
			if err != nil {
				continue
			}
			// the client's socket: its local address is the connection's remote one
			found, ok := procNetTcpEstablishedOf(file, conn.RemoteAddr(), conn.LocalAddr())
			file.Close()
			if ok {
				inode = found
				break
			}
		}
		if inode == "" {
			return 0, sidecar.ErrProcessUnknown
		}
		socket := "socket:[" + inode + "]"
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return 0, err
		}
		read := 0
		for _, entry := range entries {
			pid, err := strconv.Atoi(entry.Name())
			if err != nil {
				continue
			}
			read += 1
			if settings.HolderProcessCount < read || ctx.Err() != nil {
				break
			}
			fds, err := os.ReadDir(filepath.Join("/proc", entry.Name(), "fd"))
			if err != nil {
				continue
			}
			for _, fd := range fds {
				target, err := os.Readlink(filepath.Join("/proc", entry.Name(), "fd", fd.Name()))
				if err == nil && target == socket {
					return pid, nil
				}
			}
		}
		return 0, errors.Join(sidecar.ErrProcessUnknown, ctx.Err())
	}
}
