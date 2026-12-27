// ur id (§15.8, R-MAIL-3; MAIL-M7-17): a network's mail addresses, thin over the daemon's MailClient.
//
//	ur id create <name> [--agent] [--network=<net>]      <name>@<net>.<root>, delivering to this member's mailbox;
//	                                                     with --agent the address of this member's agent of that name
//	ur id admin-create [--network=<net>]                 the network's admin@, postmaster@ and abuse@: made, finished, moved
//	                                                     to its Team or repaired, confirmed on the terminal
//	ur id group-create <name> [--private] [--network=<net>]
//	                                                     a group address and its repo, confirmed on the terminal
//	ur id group-add <group> <member_id> [--network=<net>]
//	                                                     a member joined to a group: the only way in (§16.11)
//	ur id group-rm <group> <member_id> [--network=<net>]
//	                                                     a member out of a group's record, and its reader grant
//	                                                     of the group's repo revoked, confirmed on the terminal
//	ur id ls [--network=<net>]                           every address mailcfg holds
//	ur id rm <name> [--network=<net>]                    an address's record removed
//
// Creating and removing an address are outward actions (I-8): each goes through §5.4's gate, and while a person's
// decision is awaited the command asks for it on its own terminal (approve_here.go) and goes on. Where this computer
// can't ask, it prints ur approve <id> with where to run it and exits 1, the action running once it is run again. §15.8 gives create, group-create with --private and group-add;
// the rest of these spellings and flags are proposals until cli/UI.md exists (plan-CORE-cli-ui-missing), as
// cli/UI.md records. Addresses are printed to the person's own terminal and logged nowhere (I-13).
//
// Beside the commands' methods, id.groups lists every group with its members, its repo and whether this device
// manages it, a plain read a remote-mode app's Burner calls for its groups (B1, B16; sdk-mail-wiring); no command
// prints it yet. The group writes can take expected_repo_id from that list, and id.group_create returns the repo id.

package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The control methods ur id calls.
const (
	urMethodIdCreate      = "id.create"
	urMethodIdGroupCreate = "id.group_create"
	urMethodIdGroupAdd    = "id.group_add"
	urMethodIdGroupRemove = "id.group_rm"
	urMethodIdGroups      = "id.groups"
	urMethodIdList        = "id.ls"
	urMethodIdRemove      = "id.rm"
)

func init() {
	registerUrCommand(&urCommand{
		name: "id",
		usage: "  ur id create <name> [--agent] [--network=<net>]\n" +
			"  ur id admin-create [--network=<net>]\n" +
			"  ur id group-create <name> [--private] [--network=<net>]\n" +
			"  ur id group-add <group> <member_id> [--network=<net>]\n" +
			"  ur id group-rm <group> <member_id> [--network=<net>]\n" +
			"  ur id ls [--network=<net>]\n" +
			"  ur id rm <name> [--network=<net>]",
		summary: "create, list and remove the network's mail addresses",
		run:     runUrId,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urIdMethods)
}

// An id method's params.
type urIdParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name,omitempty"`
	// group_create's: the name a team network's directory announces the group's repo under, which an app's Burner
	// names it by; the group's name where none is given, as ur id group-create gives none.
	DisplayName string `json:"display_name,omitempty"`
	Private     bool   `json:"private,omitempty"`
	// create's: the address is the agent's of that name.
	Agent    bool        `json:"agent,omitempty"`
	MemberId *sidecar.Id `json:"member_id,omitempty"`
}

// A group member write or address removal may identify the selected group.
type urIdGroupWriteParams struct {
	urIdParams
	ExpectedRepoId urIdExpectedRepoId `json:"expected_repo_id,omitzero"`
}

// An absent field keeps zero. An explicit value must name a group repo.
type urIdExpectedRepoId sidecar.Id

// Validates a supplied repo without treating null or zero as omission.
func (self *urIdExpectedRepoId) UnmarshalJSON(value []byte) error {
	if *self != (urIdExpectedRepoId{}) {
		return errors.New("the expected group repo is named twice")
	}
	var repoId sidecar.Id
	if err := repoId.UnmarshalJSON(value); err != nil || repoId == (sidecar.Id{}) {
		return errors.New("a valid expected group repo id is required")
	}
	*self = urIdExpectedRepoId(repoId)
	return nil
}

// An address as id.ls lists it, and as id.create answers it.
type urIdAddress struct {
	Address string `json:"address"`
	Kind    string `json:"kind"`
	// Whether a receiver takes its mail: policy still grants its creator the listen.
	Known bool `json:"known"`
}

// A created address or group repo, or the approval the action waits on.
type urIdReply struct {
	Address    *urIdAddress `json:"address,omitempty"`
	RepoId     *sidecar.Id  `json:"repo_id,omitempty"`
	ApprovalId *sidecar.Id  `json:"approval_id,omitempty"`
	// where to give that approval, once ur tried on this computer (callUrIdApproved)
	approveWhere string
}

// id.ls's reply.
type urIdListReply struct {
	Addresses []*urIdAddress `json:"addresses"`
}

// The daemon's MailClient as id.groups and id.group_rm use it: *sidecar.MailClient is one.
type urIdGroupClient interface {
	Groups(ctx context.Context) ([]*sidecar.MailGroup, error)
	RemoveGroupMember(ctx context.Context, group string, memberId sidecar.Id) error
}

var _ urIdGroupClient = (*sidecar.MailClient)(nil)

// The client capability for a write on a selected group repo.
type urIdGroupRepoClient interface {
	AddGroupMemberForRepo(ctx context.Context, group string, expectedGroupRepoId sidecar.Id, memberId sidecar.Id) error
	RemoveGroupMemberForRepo(ctx context.Context, group string, expectedGroupRepoId sidecar.Id, memberId sidecar.Id) error
	DeleteGroupAddress(ctx context.Context, localPart string, expectedGroupRepoId sidecar.Id, action sidecar.MailConfigActionArgs) error
}

var _ urIdGroupRepoClient = (*sidecar.MailClient)(nil)

// Requires native support when the caller has named a group repo.
func urIdRequireGroupRepoClient(client urMailClient) (urIdGroupRepoClient, error) {
	groups, ok := client.(urIdGroupRepoClient)
	if !ok {
		return nil, errors.New("this daemon's mail cannot write to a selected group repo")
	}
	return groups, nil
}

var _ urMailClient = (*sidecar.MailClientFiledBy)(nil)
var _ urIdGroupClient = (*sidecar.MailClientFiledBy)(nil)
var _ urIdGroupRepoClient = (*sidecar.MailClientFiledBy)(nil)

// The daemon's mail client for one confirmed command, its group writes filed by statements: a daemon's evs client files
// nothing by itself.
func urMailClientFiledBy(client urMailClient, statements sidecar.EvsFileStatementFunction) urMailClient {
	if mail, ok := client.(*sidecar.MailClient); ok && statements != nil {
		return mail.FiledBy(statements)
	}
	return client
}

// One group as id.groups lists it.
type urIdGroup struct {
	Address string      `json:"address"`
	RepoId  *sidecar.Id `json:"repo_id"`
	// The members its record names, in id order; none for a group no reader honors.
	MemberIds []sidecar.Id `json:"member_ids"`
	Known     bool         `json:"known"`
	// This device may add and remove its members and delete it.
	Manages bool `json:"manages"`
}

// id.groups' reply.
type urIdGroupsReply struct {
	Groups []*urIdGroup `json:"groups"`
}

// The address kind's word.
func urIdKind(lookup *sidecar.MailAddressLookup) string {
	switch lookup.Kind {
	case protocol.MailAddressKind_MAIL_ADDRESS_ADMIN:
		return "admin"
	case protocol.MailAddressKind_MAIL_ADDRESS_ID:
		return "id"
	case protocol.MailAddressKind_MAIL_ADDRESS_GROUP:
		return "group"
	case protocol.MailAddressKind_MAIL_ADDRESS_AGENT:
		return "agent"
	case protocol.MailAddressKind_MAIL_ADDRESS_BURNER:
		return "burner"
	case protocol.MailAddressKind_MAIL_ADDRESS_BOUNCE:
		return "bounce"
	}
	return "unknown"
}

// A reply for err: the approval it waits on, or err itself.
func urIdPending(err error) (*urIdReply, error) {
	var pending *sidecar.ApprovalPendingError
	if errors.As(err, &pending) {
		approvalId := pending.ApprovalId
		return &urIdReply{ApprovalId: &approvalId}, nil
	}
	return nil, err
}

// The id methods over target, when it hosts Sidecars. group-create, group-add and group-rm are Confirm methods: only a
// control call a person confirmed on the terminal or in an app's UI runs one, since MailRepos takes a group's creation
// only so (§5.8), and a member's way into or out of a group's mail is the person's act.
func urIdMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	mail, ok := target.(urMailTarget)
	if !ok {
		return nil
	}
	client := func(call *sidecar.DaemonCall) (urMailClient, *urIdParams, error) {
		params := &urIdParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, nil, err
		}
		client, err := mail.mailClient(params.Network)
		return client, params, err
	}
	groupClient := func(call *sidecar.DaemonCall) (urIdGroupClient, *urIdParams, error) {
		client, params, err := client(call)
		if err != nil {
			return nil, nil, err
		}
		groups, ok := client.(urIdGroupClient)
		if !ok {
			return nil, nil, errors.New("this daemon's mail lists no groups")
		}
		return groups, params, nil
	}
	groupWriteClient := func(call *sidecar.DaemonCall) (urMailClient, *urIdGroupWriteParams, error) {
		params := &urIdGroupWriteParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, nil, err
		}
		client, err := mail.mailClient(params.Network)
		return client, params, err
	}
	// the client for a confirmed group command, whose person's yes files what its writes sign
	confirmed := func(ctx context.Context, client urMailClient, network string) (urMailClient, error) {
		statements, err := urMailStatements(ctx, target, network)
		if err != nil {
			return nil, err
		}
		return urMailClientFiledBy(client, statements), nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodIdCreate,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				client, params, err := client(call)
				if err != nil {
					return nil, err
				}
				lookup, err := client.CreateAlias(ctx, &sidecar.MailAliasCreateArgs{LocalPart: params.Name, Agent: params.Agent})
				if err != nil {
					return urIdPending(err)
				}
				return &urIdReply{Address: &urIdAddress{Address: lookup.Address, Kind: urIdKind(lookup), Known: lookup.Known}}, nil
			},
		},
		{
			Name:    urMethodIdGroupCreate,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				client, params, err := client(call)
				if err != nil {
					return nil, err
				}
				if client, err = confirmed(ctx, client, params.Network); err != nil {
					return nil, err
				}
				displayName := params.DisplayName
				if displayName == "" {
					displayName = params.Name
				}
				repo, err := client.CreateGroup(ctx, &sidecar.MailCreateGroupArgs{
					LocalPart: params.Name, DisplayName: displayName, Private: params.Private, Confirmed: true,
				})
				if err != nil {
					return urIdPending(err)
				}
				reply := &urIdReply{}
				if repo != nil {
					if repoId := repo.RepoId(); repoId != (sidecar.Id{}) {
						reply.RepoId = &repoId
					}
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodIdGroupAdd,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				client, params, err := groupWriteClient(call)
				if err != nil {
					return nil, err
				}
				if client, err = confirmed(ctx, client, params.Network); err != nil {
					return nil, err
				}
				if params.MemberId == nil {
					return nil, errors.New("no member id")
				}
				if repoId := sidecar.Id(params.ExpectedRepoId); repoId != (sidecar.Id{}) {
					groups, err := urIdRequireGroupRepoClient(client)
					if err != nil {
						return nil, err
					}
					if err := groups.AddGroupMemberForRepo(ctx, params.Name, repoId, *params.MemberId); err != nil {
						return urIdPending(err)
					}
				} else if err := client.AddGroupMember(ctx, params.Name, *params.MemberId); err != nil {
					return urIdPending(err)
				}
				return &urIdReply{}, nil
			},
		},
		{
			Name:    urMethodIdGroupRemove,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				client, params, err := groupWriteClient(call)
				if err != nil {
					return nil, err
				}
				if client, err = confirmed(ctx, client, params.Network); err != nil {
					return nil, err
				}
				if params.MemberId == nil {
					return nil, errors.New("no member id")
				}
				if repoId := sidecar.Id(params.ExpectedRepoId); repoId != (sidecar.Id{}) {
					groups, err := urIdRequireGroupRepoClient(client)
					if err != nil {
						return nil, err
					}
					if err := groups.RemoveGroupMemberForRepo(ctx, params.Name, repoId, *params.MemberId); err != nil {
						return nil, err
					}
				} else {
					groups, ok := client.(urIdGroupClient)
					if !ok {
						return nil, errors.New("this daemon's mail lists no groups")
					}
					if err := groups.RemoveGroupMember(ctx, params.Name, *params.MemberId); err != nil {
						return nil, err
					}
				}
				return &urIdReply{}, nil
			},
		},
		{
			Name: urMethodIdGroups,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				groups, _, err := groupClient(call)
				if err != nil {
					return nil, err
				}
				held, err := groups.Groups(ctx)
				if err != nil {
					return nil, err
				}
				reply := &urIdGroupsReply{Groups: []*urIdGroup{}}
				for _, group := range held {
					repoId := group.RepoId
					reply.Groups = append(reply.Groups, &urIdGroup{
						Address: group.Address, RepoId: &repoId, MemberIds: append([]sidecar.Id{}, group.MemberIds...),
						Known: group.Known, Manages: group.Manages,
					})
				}
				return reply, nil
			},
		},
		{
			Name: urMethodIdList,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				client, _, err := client(call)
				if err != nil {
					return nil, err
				}
				lookups, err := client.Aliases(ctx)
				if err != nil {
					return nil, err
				}
				reply := &urIdListReply{Addresses: []*urIdAddress{}}
				for _, lookup := range lookups {
					reply.Addresses = append(reply.Addresses, &urIdAddress{Address: lookup.Address, Kind: urIdKind(lookup), Known: lookup.Known})
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodIdRemove,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				client, params, err := groupWriteClient(call)
				if err != nil {
					return nil, err
				}
				action := sidecar.MailConfigActionArgs{}
				if repoId := sidecar.Id(params.ExpectedRepoId); repoId != (sidecar.Id{}) {
					groups, err := urIdRequireGroupRepoClient(client)
					if err != nil {
						return nil, err
					}
					if err := groups.DeleteGroupAddress(ctx, params.Name, repoId, action); err != nil {
						return urIdPending(err)
					}
				} else if err := client.DeleteAlias(ctx, params.Name, action); err != nil {
					return urIdPending(err)
				}
				return &urIdReply{}, nil
			},
		},
	}
}

// Prints the approval the action waits on and exits 1, or nothing for a reply that waits on none.
func urIdWaiting(ctx context.Context, cli *urCli, reply *urIdReply) error {
	if reply.ApprovalId == nil {
		return nil
	}
	where := reply.approveWhere
	if where == "" {
		where = urApproveWhere(ctx, cli, *reply.ApprovalId)
	}
	cli.printf("approval pending: run %s, then run this command again\n", where)
	return &urExitError{code: urExitFailed, err: errors.New("the action waits on that approval")}
}

func runUrId(ctx context.Context, cli *urCli, options docopt.Opts) error {
	cli.waitsForMail = true
	defer func() { cli.waitsForMail = false }()
	params := &urIdParams{Network: urOptionString(options, "--network")}
	switch {
	case options["create"] == true:
		params.Name = urOptionString(options, "<name>")
		params.Agent, _ = options.Bool("--agent")
		reply, err := callUrIdApproved(ctx, cli, urMethodIdCreate, params, false)
		if err != nil {
			return err
		}
		if err := urIdWaiting(ctx, cli, reply); err != nil {
			return err
		}
		if reply.Address != nil {
			cli.printf("%s\n", reply.Address.Address)
		}
		return nil
	case options["admin-create"] == true:
		confirmed, err := confirmOnTty(cli, urIdAdminCreateQuestion)
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		reply := &urIdReply{}
		if err := cli.callDaemon(ctx, urMethodIdAdminCreate, &urNetworkParams{Network: params.Network}, true, reply); err != nil {
			return err
		}
		if err := urIdWaiting(ctx, cli, reply); err != nil {
			return err
		}
		if reply.Address != nil {
			cli.printf("%s takes mail, and postmaster@ and abuse@ with it\n", reply.Address.Address)
		}
		return nil
	case options["group-create"] == true:
		params.Name = urOptionString(options, "<name>")
		params.Private, _ = options.Bool("--private")
		question := fmt.Sprintf("create the group %s, whose repo stores its mail once for every member?", params.Name)
		if params.Private {
			question = fmt.Sprintf("create the private group %s, whose repo stores its mail once for every member?", params.Name)
		}
		confirmed, err := confirmOnTty(cli, question)
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		reply, err := callUrIdApproved(ctx, cli, urMethodIdGroupCreate, params, true)
		if err != nil {
			return err
		}
		if err := urIdWaiting(ctx, cli, reply); err != nil {
			return err
		}
		cli.printf("the group %s is created; ur id group-add adds its members\n", params.Name)
		return nil
	case options["group-add"] == true:
		params.Name = urOptionString(options, "<group>")
		memberId, err := sidecar.ParseId(urOptionString(options, "<member_id>"))
		if err != nil {
			return fmt.Errorf("not a member id: %w", err)
		}
		params.MemberId = &memberId
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("add member %s to the group %s, which reads all of its mail?", memberId, params.Name))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		reply, err := callUrIdApproved(ctx, cli, urMethodIdGroupAdd, params, true)
		if err != nil {
			return err
		}
		if err := urIdWaiting(ctx, cli, reply); err != nil {
			return err
		}
		cli.printf("member %s is in the group %s\n", memberId, params.Name)
		return nil
	case options["group-rm"] == true:
		params.Name = urOptionString(options, "<group>")
		memberId, err := sidecar.ParseId(urOptionString(options, "<member_id>"))
		if err != nil {
			return fmt.Errorf("not a member id: %w", err)
		}
		params.MemberId = &memberId
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("remove member %s from the group %s, ending their way in to its mail from now on?", memberId, params.Name))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodIdGroupRemove, params, true, &urIdReply{}); err != nil {
			return err
		}
		cli.printf("member %s is out of the group %s\n", memberId, params.Name)
		return nil
	case options["ls"] == true:
		reply := &urIdListReply{}
		if err := cli.callDaemon(ctx, urMethodIdList, params, false, reply); err != nil {
			return err
		}
		for _, address := range reply.Addresses {
			note := ""
			if !address.Known {
				note = "  (no receiver takes its mail: its creator's grant is gone)"
			}
			cli.printf("%-6s  %s%s\n", address.Kind, address.Address, note)
		}
		return nil
	case options["rm"] == true:
		params.Name = urOptionString(options, "<name>")
		reply, err := callUrIdApproved(ctx, cli, urMethodIdRemove, params, true)
		if err != nil {
			return err
		}
		if err := urIdWaiting(ctx, cli, reply); err != nil {
			return err
		}
		cli.printf("%s is removed\n", params.Name)
		return nil
	}
	return errors.New("ur id takes create, admin-create, group-create, group-add, group-rm, ls or rm")
}
