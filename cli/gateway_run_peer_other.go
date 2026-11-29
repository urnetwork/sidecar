//go:build !darwin && !linux

// The far end of a runner's connection where the OS shows none to ur (gateway_run_peer.go): every call is refused.

package main

import (
	"net"

	"github.com/urnetwork/sidecar"
)

// Names no process.
func urGatewayRunPeer(settings *sidecar.GatewaySettings) func(conn net.Conn) (int, error) {
	return func(conn net.Conn) (int, error) {
		return 0, sidecar.ErrProcessUnknown
	}
}
