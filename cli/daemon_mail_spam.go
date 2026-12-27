// The person's spam model and spam reports (DESIGN §15.9), a confirmed app call with the caller checks of mail.rule. A
// program that runs for an agent is refused, and no native-host or MCP relay is registered.
package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
)

const urMethodMailSpam = "mail.spam"

// An inbox whose person chooses a spam model.
type urMailSpamClient interface {
	SpamRequest(context.Context, *sidecar.MailSpamRequest) (*sidecar.MailSpamResult, error)
}

// Register the operation with the daemon's mail extensions.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailSpamMethods)
}

// Require confirmation and a caller process before resolving the owner's inbox.
func urMailSpamMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	owner, ok := target.(urMailFlagsTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodMailSpam, Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			pid := urCallPid(call)
			if !call.Confirmed || pid <= 0 {
				return nil, errUrMailFlagsPersonOnly
			}
			request := &sidecar.MailSpamRequest{}
			if err := decodeUrParams(call, request); err != nil {
				return nil, err
			}
			inbox, err := owner.mailFlagsClient(ctx, request.Network, pid)
			if err != nil {
				return nil, err
			}
			client, ok := inbox.(urMailSpamClient)
			if !ok {
				return nil, sidecar.ErrMailUnbound
			}
			return client.SpamRequest(ctx, request)
		},
	}}
}
