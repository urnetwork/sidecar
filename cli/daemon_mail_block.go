// Block Wizard's confirmed app calls, following the caller checks of
// mail.flags and mail.unsubscribe. No native-host or MCP relay is registered.
package main

import (
	"context"

	"github.com/urnetwork/sidecar"
)

const urMethodMailBlock = "mail.block"

// The inbox selected for the confirmed owner must support local blocking requests.
type urMailBlockClient interface {
	BlockRequest(context.Context, *sidecar.MailBlockRequest) (*sidecar.MailBlockResult, error)
}

// Register the block operation with the daemon's mail extensions.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailBlockMethods)
}

// Require confirmation and a caller process before resolving the owner's inbox.
func urMailBlockMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	owner, ok := target.(urMailFlagsTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodMailBlock, Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			pid := urCallPid(call)
			if !call.Confirmed || pid <= 0 {
				return nil, errUrMailFlagsPersonOnly
			}
			request := &sidecar.MailBlockRequest{}
			if err := decodeUrParams(call, request); err != nil {
				return nil, err
			}
			inbox, err := owner.mailFlagsClient(ctx, request.Network, pid)
			if err != nil {
				return nil, err
			}
			client, ok := inbox.(urMailBlockClient)
			if !ok {
				return nil, sidecar.ErrMailUnbound
			}
			return client.BlockRequest(ctx, request)
		},
	}}
}
