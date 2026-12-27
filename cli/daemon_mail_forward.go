// The person's forwarding (sidecar's mail_forward_manage.go), a confirmed app call with the caller checks of mail.block.
// It sends a person's mail out of the network, so a program that runs for an agent is refused, and no native-host or MCP
// relay is registered.
package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
)

const urMethodMailForward = "mail.forward"

// An inbox whose mail may go on.
type urMailForwardClient interface {
	ForwardRequest(context.Context, *sidecar.MailForwardRequest) (*sidecar.MailForwardResult, error)
}

// Register the forwarding operation with the daemon's mail extensions.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailForwardMethods)
}

// Require confirmation and a caller process before resolving the owner's inbox.
func urMailForwardMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	owner, ok := target.(urMailFlagsTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodMailForward, Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			pid := urCallPid(call)
			if !call.Confirmed || pid <= 0 {
				return nil, errUrMailFlagsPersonOnly
			}
			request := &sidecar.MailForwardRequest{}
			if err := decodeUrParams(call, request); err != nil {
				return nil, err
			}
			inbox, err := owner.mailFlagsClient(ctx, request.Network, pid)
			if err != nil {
				return nil, err
			}
			client, ok := inbox.(urMailForwardClient)
			if !ok {
				return nil, sidecar.ErrMailUnbound
			}
			return sidecar.MailForwardResultOf(client.ForwardRequest(ctx, request))
		},
	}}
}
