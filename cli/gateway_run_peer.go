// The far end of a connection `ur gateway run`'s runner accepted (DESIGN-COMPUTE §8.8; GW-M12-08; sidecar's
// gateway_run.go): the pid of the process holding the other socket, which each OS's file reads within
// GatewaySettings.HolderLookupTimeout, as the gateway's holder lookup reads a port's (gateway_holder.go). Linux's
// /proc/net/tcp and tcp6 name the client socket's inode and /proc/<pid>/fd the process holding it, of this user's
// processes alone (gateway_run_peer_linux.go); macOS's lsof names this user's processes holding either end
// (gateway_run_peer_darwin.go); another system names none, so the runner refuses every call there, failing closed.

package main

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
)

// /proc/net/tcp's remote address column and an established socket's state: format values.
const (
	procNetTcpRemoteColumn     = 2
	procNetTcpEstablishedState = "01"
)

// The inode of table's established socket whose local address is local and remote address remote, false where none
// is.
func procNetTcpEstablishedOf(table io.Reader, local net.Addr, remote net.Addr) (string, bool) {
	localTcp, ok := local.(*net.TCPAddr)
	remoteTcp, okRemote := remote.(*net.TCPAddr)
	if !ok || !okRemote {
		return "", false
	}
	wantLocal := procNetTcpAddress(localTcp.IP, localTcp.Port)
	wantRemote := procNetTcpAddress(remoteTcp.IP, remoteTcp.Port)
	scanner := bufio.NewScanner(table)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) <= procNetTcpInodeColumn || fields[procNetTcpStateColumn] != procNetTcpEstablishedState ||
			!strings.EqualFold(fields[procNetTcpLocalColumn], wantLocal) || !strings.EqualFold(fields[procNetTcpRemoteColumn], wantRemote) {
			continue
		}
		return fields[procNetTcpInodeColumn], true
	}
	return "", false
}

// The pids lsof's -Fp output names, each once, in order.
func lsofPids(output []byte) []int {
	pids := []int{}
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "p") {
			continue
		}
		pid, err := strconv.Atoi(line[1:])
		if err != nil || pid <= 0 {
			continue
		}
		seen := false
		for _, other := range pids {
			seen = seen || other == pid
		}
		if !seen {
			pids = append(pids, pid)
		}
	}
	return pids
}
