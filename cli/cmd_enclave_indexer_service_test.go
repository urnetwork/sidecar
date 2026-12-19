//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Exercise the measured command's role selection without booting a guest.
package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Only the verified indexer role wires a start. Selection on its own
// cannot open anything on a machine without that exact enrollment.
func TestUrEnclaveIndexerBinding(t *testing.T) {
	for _, role := range []protocol.EnclaveRole{0, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, 99} {
		joined := &sidecar.EnclaveGuestJoined{SidecarId: sidecar.NewId(), Bootstrap: &protocol.EnclaveBootstrap{Role: role}}
		args := &sidecar.EnclaveDaemonArgs{Joined: joined}
		bindUrEnclaveIndexer(args, &sidecar.Sidecar{})
		if (args.StartIndexer != nil) != (role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER) || args.Agents != nil {
			t.Fatalf("wrong service selection for %d", role)
		}
		if args.StartIndexer == nil {
			continue
		}
		start := func(ctx context.Context) {
			t.Helper()
			if actual, err := args.StartIndexer(ctx, netip.MustParseAddr("192.0.2.1")); actual != nil || !errors.Is(err, sidecar.ErrEnclaveDaemonUnavailable) {
				t.Fatalf("unadmitted daemon started a role: %v", err)
			}
		}
		start(t.Context())
		joined.Bootstrap.Role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
		start(t.Context())
		joined.Bootstrap.Role = role
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		start(ctx)
	}
}
