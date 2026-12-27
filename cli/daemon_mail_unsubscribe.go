// The daemon's method for a remote-mode app's one-click unsubscribe (DESIGN.md §15.9's Mail tools item 1; DESIGN-UI.md
// B19; QD-1753; D-CORE-13): what sdk's Inbox().Unsubscribe calls on ur daemon, beside daemon_mail.go's inbox methods.
//
//	mail.unsubscribe  one unsubscribe from the list that sent a message, by its id as mail.list names it
//	                  (MailClient.Unsubscribe): a Confirm method for a known caller outside the hosted networks' Harness
//	                  runs, as mail.flags is, so no MCP session or hook reaches it and ur native-host relays none. A
//	                  person's ur mail unsubscribe calls it too (cmd_mail_mark.go). The request it makes is an outward
//	                  action (kind 30, I-8): the core files it at the daemon's gate, so the reply names the approval a
//	                  person decides while it waits, and the list's answer, sent, queued or refused, once the gate
//	                  passes it
//
// Params are read strictly. The reply carries a state, a status and an approval id, never the list's URL, an address
// or a header, and no refusal names one (I-13).

package cli

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The method.
const urMethodMailUnsubscribe = "mail.unsubscribe"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailUnsubscribeMethods)
}

// The daemon's MailClient as the method uses it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailUnsubscribeClient interface {
	Unsubscribe(ctx context.Context, ref sidecar.MailMessageRef, args *sidecar.MailUnsubscribeArgs) (*sidecar.MailUnsubscribeResult, error)
}

var _ urMailUnsubscribeClient = (*sidecar.MailClient)(nil)

// Refuses an unsubscribe when the caller cannot be identified as a person outside the hosted Harness runs.
var errUrMailUnsubscribePersonOnly = errors.New("unsubscribing requires a confirmed caller outside a harness")

// mail.unsubscribe's params: the network, and the message's id as mail.list names it.
type urMailUnsubscribeParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id"`
}

// mail.unsubscribe's reply: the list's answer or a queued job, with its status; or the approval a person decides.
type urMailUnsubscribeReply struct {
	State      string      `json:"state,omitempty"`
	Status     int         `json:"status,omitempty"`
	ApprovalId *sidecar.Id `json:"approval_id,omitempty"`
	// When the list was asked, in unix milliseconds, where it was before this call and not now.
	AskedBeforeMillis int64 `json:"asked_before_ms,omitempty"`
}

// The method over target, when its networks run mail: the caller is checked as mail.flags' is, against every hosted
// network's runs (urMailFlagsTarget), before the network's mail is opened.
func urMailUnsubscribeMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(urMailFlagsTarget); !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodMailUnsubscribe,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				personTarget, ok := target.(urMailFlagsTarget)
				pid := urCallPid(call)
				if !ok || !call.Confirmed || pid <= 0 {
					return nil, errUrMailUnsubscribePersonOnly
				}
				params := &urMailUnsubscribeParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				ref, err := sidecar.ParseMailMessageRef(params.Id)
				if err != nil {
					return nil, err
				}
				inbox, err := personTarget.mailFlagsClient(ctx, params.Network, pid)
				if err != nil {
					if errors.Is(err, errUrMailFlagsPersonOnly) {
						return nil, errUrMailUnsubscribePersonOnly
					}
					return nil, err
				}
				client, ok := inbox.(urMailUnsubscribeClient)
				if !ok {
					return nil, errors.New("this daemon's mail has no unsubscribe")
				}
				result, err := client.Unsubscribe(ctx, ref, &sidecar.MailUnsubscribeArgs{Confirmed: true})
				var pending *sidecar.ApprovalPendingError
				switch {
				case errors.As(err, &pending):
					approvalId := pending.ApprovalId
					return &urMailUnsubscribeReply{ApprovalId: &approvalId}, nil
				case err != nil:
					return nil, err
				case result == nil:
					return nil, sidecar.ErrMailUnsubscribeUncertain
				}
				return &urMailUnsubscribeReply{State: result.State, Status: result.Status, AskedBeforeMillis: result.AskedBeforeMillis}, nil
			},
		},
	}
}
