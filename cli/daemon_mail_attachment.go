// The daemon's method for a remote-mode app that saves a message's attachment (DESIGN-UI.md B12; DESIGN.md §15.7;
// D-CORE-13): what sdk's Inbox().SaveAttachment calls on ur daemon, beside daemon_mail.go's inbox methods.
//
//	mail.attachment  writes one attachment, by its message's id as mail.list names it and its index as mail.read gives
//	                 it, to a new file in a folder of the person's (MailClient.SaveAttachment): a Confirm method for a
//	                 known caller outside the hosted networks' Harness runs, as mail.flags is, so no MCP session, hook or
//	                 ur command reaches it and ur native-host relays none. An agent lists attachments and opens none; it
//	                 asks the person to (DESIGN-COMPUTE.md §23.4). A Long method, a large attachment over a slow line
//	                 taking minutes: the app's session ending stops it, and leaves no file
//
// Params are read strictly. The reply names the file, for the app to open or show; nothing logs it (I-13).

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The method.
const urMethodMailAttachment = "mail.attachment"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailAttachmentMethods)
}

// The daemon's MailClient as the method uses it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailAttachmentClient interface {
	SaveAttachment(ctx context.Context, args *sidecar.MailAttachmentArgs, directory string) (*sidecar.MailAttachmentSaved, error)
}

var _ urMailAttachmentClient = (*sidecar.MailClient)(nil)

// Refuses a save when the caller cannot be identified as a person outside the hosted Harness runs.
var errUrMailAttachmentPersonOnly = errors.New("saving an attachment requires a confirmed caller outside a harness")

// mail.attachment's params: the network, the message's id as mail.list names it, the attachment's index as mail.read gives
// it, and the folder by its whole path.
type urMailAttachmentParams struct {
	Network   string `json:"network,omitempty"`
	Id        string `json:"id"`
	Index     int    `json:"index"`
	Directory string `json:"directory"`
}

// The method over target, when its networks run mail: the caller is checked as mail.flags' is, against every hosted
// network's runs (urMailFlagsTarget), before the network's mail is opened.
func urMailAttachmentMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	personTarget, ok := target.(urMailFlagsTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodMailAttachment,
			Confirm: true,
			Long:    true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				pid := urCallPid(call)
				if !call.Confirmed || pid <= 0 {
					return nil, errUrMailAttachmentPersonOnly
				}
				params := &urMailAttachmentParams{}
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
						return nil, errUrMailAttachmentPersonOnly
					}
					return nil, err
				}
				client, ok := inbox.(urMailAttachmentClient)
				if !ok {
					return nil, errors.New("this daemon's mail saves no attachments")
				}
				return client.SaveAttachment(ctx, &sidecar.MailAttachmentArgs{Month: ref.Month, Id: ref.Id, Index: params.Index}, params.Directory)
			},
		},
	}
}
