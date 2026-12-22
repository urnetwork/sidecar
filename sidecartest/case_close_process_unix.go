//go:build linux || darwin

// This process's sockets, read from its descriptors for the leftovers check (case_close_leftovers.go).

package sidecartest

import (
	"errors"
	"net/netip"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// Every socket among this process's descriptors that takes connections, or is bound for datagrams with no peer. A
// descriptor that closes while it is read is gone.
func caseOpenSockets() ([]caseSocket, error) {
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return nil, err
	}
	sockets := []caseSocket{}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		socketType, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil {
			continue
		}
		address, err := unix.Getsockname(fd)
		if err != nil {
			continue
		}
		network, name, port := "", "", 0
		switch bound := address.(type) {
		case *unix.SockaddrInet4:
			network, port = "ip", bound.Port
			name = netip.AddrPortFrom(netip.AddrFrom4(bound.Addr), uint16(bound.Port)).String()
		case *unix.SockaddrInet6:
			network, port = "ip", bound.Port
			name = netip.AddrPortFrom(netip.AddrFrom16(bound.Addr), uint16(bound.Port)).String()
		case *unix.SockaddrUnix:
			network, name = "unix", bound.Name
		default:
			continue
		}
		switch socketType {
		case unix.SOCK_STREAM:
			listening, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
			if errors.Is(err, unix.ENOPROTOOPT) {
				// macOS does not say whether a socket listens: one bound with no peer does, or is about to close
				if _, peerErr := unix.Getpeername(fd); peerErr != nil && (port != 0 || network == "unix" && name != "") {
					listening, err = 1, nil
				}
			}
			if err != nil || listening == 0 {
				continue
			}
			if network == "ip" {
				network = "tcp"
			}
		case unix.SOCK_DGRAM:
			if _, err := unix.Getpeername(fd); err == nil || (network == "ip" && port == 0) || name == "" {
				continue
			}
			if network == "ip" {
				network = "udp"
			}
		default:
			continue
		}
		sockets = append(sockets, caseSocket{network: network, address: name})
	}
	return sockets, nil
}
