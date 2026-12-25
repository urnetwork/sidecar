// The person's rule in Burner (DESIGN §15.9.2), a confirmed app call with the caller checks of mail.block. A program
// that runs for an agent is refused, and no native-host or MCP relay is registered.
package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
)

const urMethodMailRule = "mail.rule"

// An inbox that keeps the person's rules.
type urMailRuleClient interface {
	ListRuleRequest(context.Context, *sidecar.MailListRuleRequest) (*sidecar.MailListRuleResult, error)
}

// Register the rule operation with the daemon's mail extensions.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailRuleMethods)
}

// Require confirmation and a caller process before resolving the owner's inbox.
func urMailRuleMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	owner, ok := target.(urMailFlagsTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodMailRule, Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			pid := urCallPid(call)
			if !call.Confirmed || pid <= 0 {
				return nil, errUrMailFlagsPersonOnly
			}
			request := &sidecar.MailListRuleRequest{}
			if err := decodeUrParams(call, request); err != nil {
				return nil, err
			}
			inbox, err := owner.mailFlagsClient(ctx, request.Network, pid)
			if err != nil {
				return nil, err
			}
			client, ok := inbox.(urMailRuleClient)
			if !ok {
				return nil, sidecar.ErrMailUnbound
			}
			return client.ListRuleRequest(ctx, request)
		},
	}}
}
