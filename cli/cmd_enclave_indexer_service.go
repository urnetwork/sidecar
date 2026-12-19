//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The measured command binds its own enrolled network. It never borrows
// the general daemon's sockets or enables a receiver by changing config.
package main

import (
	"context"
	"net/netip"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Install only on the indexer branch of the verified boot.
func bindUrEnclaveIndexer(args *sidecar.EnclaveDaemonArgs, running *sidecar.Sidecar) {
	if args.Joined == nil || args.Joined.Bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
		return
	}
	joined := args.Joined
	args.StartIndexer = func(ctx context.Context, address netip.Addr) (*sidecar.EnclaveDaemonIndexer, error) {
		if ctx.Err() != nil || running == nil || joined.Bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
			return nil, sidecar.ErrEnclaveDaemonUnavailable
		}
		identity := running.Identity()
		if identity == nil || identity.SidecarId != joined.SidecarId || !running.Admitted() {
			return nil, sidecar.ErrEnclaveDaemonUnavailable
		}
		clients, err := urNetworkClientsOf(running)
		if err != nil {
			return nil, err
		}
		// The same local client feeds the network's search engine and receiver.
		if _, err := clients.evsClient(); err != nil {
			return nil, err
		}
		return running.StartEnclaveIndexer(ctx, joined, address)
	}
}
