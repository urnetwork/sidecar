// The daemon's methods for the network's admin@ inbox (DESIGN.md §15.7, §15.8's Admin row, §8.8; D-KEYS-17; MAIL-5):
// what ur id admin-create and a remote-mode app's Book().CreateAdminInbox and State call, beside cmd_id.go's.
//
//	id.admin         how far the inbox is, whether this device reads it and may make it (MailClient.AdminInbox), a plain
//	                 read
//	id.admin_create  a person's confirmed act that makes, finishes, moves or repairs it (MailClient.CreateAdminInbox):
//	                 a Confirm method, since it files statements in their name as mail.enable does, by the poster of
//	                 their yes. Its record is an outward action (I-8), so it answers the approval it waits on
//
// Params are read strictly, and nothing here logs an address (I-13).

package cli

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The methods.
const (
	urMethodIdAdmin       = "id.admin"
	urMethodIdAdminCreate = "id.admin_create"
)

// What ur id admin-create asks before it makes anything.
const urIdAdminCreateQuestion = "Make your network's admin@ inbox? postmaster@ and abuse@ arrive there too. Its mail goes to the owner's mailbox, or in a Team to one inbox that every owner and admin reads."

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urIdAdminMethods)
}

// The daemon's MailClient as the methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urIdAdminClient interface {
	AdminInbox(ctx context.Context) (*sidecar.MailAdminInbox, error)
	CreateAdminInbox(ctx context.Context, args *sidecar.MailCreateAdminInboxArgs, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailAddressLookup, error)
}

var _ urIdAdminClient = (*sidecar.MailClient)(nil)

// id.admin's reply.
type urIdAdminReply struct {
	// admin@<net>.<root>, which postmaster@ and abuse@ are aliases of.
	Address string `json:"address"`
	// absent, unfinished or standing.
	State string `json:"state"`
	// The repo its mail goes to, the Owner's mailbox or a Team's admin inbox; none while neither stands.
	RepoId *sidecar.Id `json:"repo_id,omitempty"`
	// This device reads its mail.
	Reads bool `json:"reads"`
	// id.admin_create would run here and has something to do.
	MayCreate bool `json:"may_create"`
}

// The methods over target, when its networks run mail.
func urIdAdminMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	mail, ok := target.(urMailTarget)
	if !ok {
		return nil
	}
	client := func(call *sidecar.DaemonCall) (urIdAdminClient, string, error) {
		params := &urNetworkParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, "", err
		}
		client, err := mail.mailClient(params.Network)
		if err != nil {
			return nil, "", err
		}
		admin, ok := client.(urIdAdminClient)
		if !ok {
			return nil, "", errors.New("this daemon's mail makes no admin inbox")
		}
		return admin, params.Network, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodIdAdmin,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				admin, _, err := client(call)
				if err != nil {
					return nil, err
				}
				inbox, err := admin.AdminInbox(ctx)
				if err != nil {
					return nil, err
				}
				reply := &urIdAdminReply{Address: inbox.Address, State: string(inbox.State), Reads: inbox.Reads, MayCreate: inbox.MayCreate}
				if inbox.RepoId != (sidecar.Id{}) {
					repoId := inbox.RepoId
					reply.RepoId = &repoId
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodIdAdminCreate,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				admin, network, err := client(call)
				if err != nil {
					return nil, err
				}
				statements, err := urMailStatements(ctx, target, network)
				if err != nil {
					return nil, err
				}
				lookup, err := admin.CreateAdminInbox(ctx, &sidecar.MailCreateAdminInboxArgs{Confirmed: true}, statements)
				if err != nil {
					return urIdPending(err)
				}
				return &urIdReply{Address: &urIdAddress{Address: lookup.Address, Kind: urIdKind(lookup), Known: lookup.Known}}, nil
			},
		},
	}
}
