// mail.find: a search of the member's mail wherever it is (MailClient.Find), for the person's own app alone: a desktop
// app on a daemon that is paired with the mail receiver has no other way to it. An agent searches as it did, through
// its own tools. What is searched for is not logged.

package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
)

const urMethodMailFind = "mail.find"

// mail.find's params: MailFindArgs and the call's network.
type urMailFindParams struct {
	Network string `json:"network,omitempty"`
	sidecar.MailFindArgs
}

// mail.find's reply.
type urMailFindReply struct {
	Hits    []*sidecar.MailFindHit `json:"hits"`
	Limited bool                   `json:"limited,omitempty"`
	// What of the mail wasn't searched, absent where all of it was, or where nothing more is known than Limited.
	LeftOut *sidecar.SearchLeftOut `json:"left_out,omitempty"`
	// The receiver is away: only what this device kept was searched.
	Kept bool `json:"kept,omitempty"`
}

// A search shows what outsiders wrote: a harness's shell gets none of it (screen), and any run that the caller belongs to
// is tainted first all the same, since a hit does not say who sent it.
func urMailFindMethods(
	screen func(ctx context.Context, call *sidecar.DaemonCall, network string) (urMailInboxClient, error),
	taint func(ctx context.Context, call *sidecar.DaemonCall, network string) error,
) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{{
		Name: urMethodMailFind,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urMailFindParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			inbox, err := screen(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			result, err := inbox.Find(ctx, &params.MailFindArgs)
			if err != nil {
				return nil, err
			}
			if len(result.Hits) != 0 {
				if err := taint(ctx, call, params.Network); err != nil {
					return nil, err
				}
			}
			return &urMailFindReply{Hits: append([]*sidecar.MailFindHit{}, result.Hits...), Limited: result.Limited, LeftOut: result.LeftOut, Kept: result.Kept}, nil
		},
	}}
}
