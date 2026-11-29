// The far end of a runner's connection on macOS (gateway_run_peer.go): lsof's listing of the established sockets with
// an end at the connection's remote address, this process's own left out.

package main

import (
	"context"
	"net"
	"os"
	"os/exec"

	"github.com/urnetwork/sidecar"
)

// The lookup over settings' bounds.
func urGatewayRunPeer(settings *sidecar.GatewaySettings) func(conn net.Conn) (int, error) {
	return func(conn net.Conn) (int, error) {
		remote, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			return 0, sidecar.ErrProcessUnknown
		}
		ctx, cancel := context.WithTimeout(context.Background(), settings.HolderLookupTimeout)
		defer cancel()
		output, err := exec.CommandContext(ctx, darwinLsofPath, "-nP", "-a", "-iTCP@"+remote.String(), "-sTCP:ESTABLISHED", "-Fp").Output()
		if err != nil {
			return 0, sidecar.ErrProcessUnknown
		}
		own := os.Getpid()
		peers := []int{}
		for _, pid := range lsofPids(output) {
			if pid != own {
				peers = append(peers, pid)
			}
		}
		if len(peers) != 1 {
			// none, or more than one holding that end: no one process is named
			return 0, sidecar.ErrProcessUnknown
		}
		return peers[0], nil
	}
}
