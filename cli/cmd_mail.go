// ur mail (§15.6, §15.15; MAIL-M7-17): a network's mail, which the daemon's mail component runs and keeps the daemon up
// while it is on (§5.8).
//
//	ur mail enable [--network=<net>]   asks on /dev/tty, then turns mail on: mailcfg, this device's member's mailbox and
//	                                   its RepoAdmin, their statements filed by that yes, then POST /mail/enable, which
//	                                   turns on the network's mail records (§12)
//	ur mail enable --here [--network=<net>]
//	                                   asks on /dev/tty, then makes this device the Community network's receiver, its
//	                                   store holding a new mailbox: for a network whose receiving device is gone, and
//	                                   refused while another of its devices still receives (§15.4)
//	ur mail disable [--network=<net>]  asks on /dev/tty, then turns mail off: POST /mail/disable, after which the
//	                                   network's addresses take no mail. Its messages and addresses stay
//	ur mail status [--network=<net>]   the network's mail status, this device's receiver and sender, each with why it
//	                                   does not run where it does not, and §15.6's prompt for a desktop, NAS or VPS
//	                                   indexer while none stands
//	ur mail credential [--network=<net>]
//	                                   the network's IMAP and submission credential, shown once on the terminal
//	                                   (cmd_mail_credential.go)
//	ur mail recipients rm <alias> <recipient> [--network=<net>]
//	                                   removes an approved recipient, asked on /dev/tty (cmd_mail_recipients.go)
//	ur mail place [--network=<net>]    where this device's mail is on a Community network: its own store, the
//	                                   receiver it is paired with, or a receiver it is not (cmd_mail_place.go)
//
// `ur status` prints a mail line from the same method for each hosted network, and the prompt while it holds. The
// design names the commands' flags nowhere: --network is this file's, as cli/UI.md records (plan-CORE-cli-ui-missing).
// Nothing here prints an address or an alias but to the person's own terminal, and nothing logs one (I-13).

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur mail and ur status call.
const (
	urMethodMailEnable  = "mail.enable"
	urMethodMailDisable = "mail.disable"
	urMethodMailStatus  = "mail.status"
)

func init() {
	registerUrCommand(&urCommand{
		name: "mail",
		usage: "  ur mail enable [--here] [--network=<net>]\n  ur mail disable [--network=<net>]\n  ur mail status [--network=<net>]\n  ur mail credential [--network=<net>]\n" +
			"  ur mail recipients rm <alias> <recipient> [--network=<net>]\n  ur mail place [--network=<net>]\n  ur mail records [--network=<net>] [--check]\n  ur mail records fix [--network=<net>] [--dry-run] [--yes]\n" +
			"  ur mail indexer grant [--network=<net>]\n  ur mail indexer revoke [--network=<net>]",
		summary: "turn mail on or off for the network, check its records, show its status, make its IMAP credential, remove an approved recipient, review placement or manage mailbox indexing",
		run:     runUrMail,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailMethods)
	urStatusSections = append(urStatusSections, printUrStatusMail)
}

// What ur mail enable asks before it makes anything.
const urMailEnableQuestion = "Turn mail on for your network? It makes the network's mail settings and your mailbox, and the daemon stays up while mail is on."

// What ur mail enable --here asks before it makes a mailbox beside one a lost device held.
const urMailHereQuestion = "Receive your network's mail on this device from now on? Do this only when the device that received it is gone: this one starts a new mailbox, and mail kept only on the other device stays there."

// mail.enable's parameters.
type urMailEnableParams struct {
	Network string `json:"network,omitempty"`
	// this device takes the receiver's place on a Community network (MailClient.ChooseReceiverHere)
	Here bool `json:"here,omitempty"`
}

// What ur mail disable asks before the network's addresses stop taking mail.
const urMailDisableQuestion = "Turn mail off for your network? Its addresses stop taking mail on every device; your messages and addresses stay."

// The daemon's MailClient as the mail and id methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailClient interface {
	EnableFiledBy(ctx context.Context, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailEnabled, error)
	ChooseReceiverFiledBy(ctx context.Context, origin sidecar.SidecarActOrigin, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailEnabled, error)
	Disable(ctx context.Context) error
	Status(ctx context.Context) (*sidecar.MailClientStatus, error)
	Aliases(ctx context.Context) ([]*sidecar.MailAddressLookup, error)
	CreateAlias(ctx context.Context, args *sidecar.MailAliasCreateArgs) (*sidecar.MailAddressLookup, error)
	DeleteAlias(ctx context.Context, localPart string, action sidecar.MailConfigActionArgs) error
	CreateGroup(ctx context.Context, args *sidecar.MailCreateGroupArgs) (*sidecar.EvsRepo, error)
	AddGroupMember(ctx context.Context, group string, memberId sidecar.Id) error
}

// What the mail and id methods act on: a target hosting Sidecars, each with its MailClient.
type urMailTarget interface {
	// The MailClient of network, a hosted one by name, or, empty, §5.8's pick.
	mailClient(network string) (urMailClient, error)
}

// The hosted network's MailClient.
func (self *urDaemonNetwork) mailClient(network string) (urMailClient, error) {
	running, err := self.mailSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.StartMail()
}

// A target whose confirmed mail commands file statements on the network they name.
type urMailStatementTarget interface {
	mailStatements(network string) (sidecar.EvsFileStatementFunction, error)
}

// The poster of the person's yes on network, picked as mailClient picks it.
func (self *urDaemonNetwork) mailStatements(network string) (sidecar.EvsFileStatementFunction, error) {
	running, err := self.mailSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.ConfirmedStatements(self.presenceCheck(running)), nil
}

// The poster of a confirmed mail command over target, nil where the target has none, which leaves the client's own.
func urMailStatements(target any, network string) (sidecar.EvsFileStatementFunction, error) {
	if statements, ok := target.(urMailStatementTarget); ok {
		return statements.mailStatements(network)
	}
	return nil, nil
}

// The hosted network's running sidecar, by name or by §5.8's pick.
func (self *urDaemonNetwork) mailSidecar(network string) (*sidecar.Sidecar, error) {
	if self.daemon == nil {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	networkId, err := self.daemon.ResolveNetwork(&sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, network)
	if err != nil {
		return nil, err
	}
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	return running, nil
}

// mail.enable's reply.
type urMailEnableReply struct {
	EnabledTimeMillis int64 `json:"enabled_time_ms"`
}

// mail.disable's reply: mail's state after it, which is always off.
type urMailDisableReply struct {
	Enabled bool `json:"enabled"`
}

// mail.status's reply: the status, ids and flags only. Receiving to Problem are this device's receiver; Sender is its
// sender, nil from a daemon that says nothing of one, whose status then prints no sender line.
type urMailStatusReply struct {
	Enabled          bool               `json:"enabled"`
	NetworkKnown     bool               `json:"network_known"`
	StorageFull      bool               `json:"storage_full,omitempty"`
	Spent            bool               `json:"spent,omitempty"`
	DirectMx         bool               `json:"direct_mx,omitempty"`
	Receiving        bool               `json:"receiving"`
	Listening        bool               `json:"listening"`
	Serving          bool               `json:"serving"`
	ApprovalId       *sidecar.Id        `json:"approval_id,omitempty"`
	Problem          string             `json:"problem,omitempty"`
	Sender           *urMailSenderReply `json:"sender,omitempty"`
	MailIndexer      bool               `json:"mail_indexer"`
	MailIndexerKnown bool               `json:"mail_indexer_known"`
	Prompt           string             `json:"prompt,omitempty"`
	// What the member is told of an indexer enclave that reads their incoming mail (DESIGN-COMPUTE §11.10).
	IndexerNotice *sidecar.MailIndexerNotice `json:"indexer_notice,omitempty"`
}

// mail.status's sender part (sidecar.MailClientSenderStatus): whether this device's sender runs, and why not where it
// does not.
type urMailSenderReply struct {
	Running bool   `json:"running"`
	Problem string `json:"problem,omitempty"`
}

// The reply of status.
func urMailStatusReplyOf(status *sidecar.MailClientStatus) *urMailStatusReply {
	reply := &urMailStatusReply{
		Enabled:          status.Enabled,
		Receiving:        status.Receiver.Running,
		Listening:        status.Receiver.Listening,
		Serving:          status.Receiver.Serving,
		ApprovalId:       status.Receiver.ApprovalId,
		Problem:          status.Receiver.Problem,
		Sender:           &urMailSenderReply{Running: status.Sender.Running, Problem: status.Sender.Problem},
		MailIndexer:      status.MailIndexer,
		MailIndexerKnown: status.MailIndexerKnown,
		Prompt:           status.Prompt,
		IndexerNotice:    status.IndexerNotice,
	}
	if status.Network != nil {
		reply.NetworkKnown = true
		reply.StorageFull = status.Network.StorageFull
		reply.Spent = status.Network.Spent
		reply.DirectMx = status.Network.DirectMx
	}
	return reply
}

// Starts each hosted network's mail component, so a network with mail on keeps the daemon up from its start (§5.8).
func (self *urDaemonNetwork) startMail() {
	for _, hosted := range self.hosted() {
		startUrHostedMail(hosted.Sidecar)
	}
}

// Attaches mail to the existing network at startup or to a newly enrolled or paired network.
func startUrHostedMail(running *sidecar.Sidecar) {
	if _, err := running.StartMail(); err != nil {
		fmt.Fprintf(os.Stderr, "ur: a network's mail did not start: %v\n", err)
	}
}

// The mail methods over target, when it hosts Sidecars: registered once the daemon hosts its networks, which is when
// their mail components start.
func urMailMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if network, ok := target.(*urDaemonNetwork); ok {
		network.startMail()
	}
	mail, ok := target.(urMailTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodMailEnable,
			// it makes repos in the person's name, so it is their yes: ur's on /dev/tty, or an app's button
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailEnableParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				client, err := mail.mailClient(params.Network)
				if err != nil {
					return nil, err
				}
				statements, err := urMailStatements(target, params.Network)
				if err != nil {
					return nil, err
				}
				enable := client.EnableFiledBy
				if params.Here {
					enable = func(ctx context.Context, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailEnabled, error) {
						return client.ChooseReceiverFiledBy(ctx, sidecar.SidecarActConfirmed, fileStatement)
					}
				}
				enabled, err := enable(ctx, statements)
				if err != nil {
					return nil, err
				}
				return &urMailEnableReply{EnabledTimeMillis: enabled.EnabledTime.UnixMilli()}, nil
			},
		},
		{
			Name: urMethodMailDisable,
			// every address of the network stops taking mail, so it is the person's yes
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				client, err := mail.mailClient(params.Network)
				if err != nil {
					return nil, err
				}
				if err := client.Disable(ctx); err != nil {
					return nil, err
				}
				return &urMailDisableReply{}, nil
			},
		},
		{
			Name: urMethodMailStatus,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				client, err := mail.mailClient(params.Network)
				if err != nil {
					return nil, err
				}
				status, err := client.Status(ctx)
				if err != nil {
					return nil, err
				}
				return urMailStatusReplyOf(status), nil
			},
		},
	}
}

func runUrMail(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	switch {
	case options["records"] == true:
		return runUrMailRecords(ctx, cli, options)
	case options["enable"] == true:
		here, question := options["--here"] == true, urMailEnableQuestion
		if here {
			question = urMailHereQuestion
		}
		confirmed, err := confirmOnTty(cli, question)
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("mail is as it was\n")
			return nil
		}
		reply := &urMailEnableReply{}
		if err := cli.callDaemon(ctx, urMethodMailEnable, &urMailEnableParams{Network: network, Here: here}, true, reply); err != nil {
			return err
		}
		cli.printf("mail is on for the network; the daemon stays up while it is\n")
		return nil
	case options["disable"] == true:
		confirmed, err := confirmOnTty(cli, urMailDisableQuestion)
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("mail is as it was\n")
			return nil
		}
		reply := &urMailDisableReply{}
		if err := cli.callDaemon(ctx, urMethodMailDisable, &urNetworkParams{Network: network}, true, reply); err != nil {
			return err
		}
		cli.printf("mail is off for the network: its addresses take no mail, and its messages stay\n")
		return nil
	case options["status"] == true:
		reply := &urMailStatusReply{}
		if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{Network: network}, false, reply); err != nil {
			return err
		}
		for _, line := range formatUrMailStatus(reply) {
			cli.printf("%s\n", line)
		}
		return nil
	case options["credential"] == true:
		return runUrMailCredential(ctx, cli, network)
	case options["recipients"] == true && options["rm"] == true:
		return runUrMailRecipientsRemove(ctx, cli, network, urOptionString(options, "<alias>"), urOptionString(options, "<recipient>"))
	case options["indexer"] == true:
		return runUrMailIndexer(ctx, cli, network, options["revoke"] == true)
	case options["place"] == true:
		return runUrMailPlace(ctx, cli, network)
	}
	return errors.New("ur mail takes enable, disable, status, credential, recipients rm, records, place, indexer grant or indexer revoke")
}

// The status as a person reads it.
func formatUrMailStatus(reply *urMailStatusReply) []string {
	lines := []string{}
	state := "off"
	if reply.Enabled {
		state = "on"
	}
	notes := []string{}
	if reply.StorageFull {
		notes = append(notes, "storage full: receivers defer mail")
	}
	if reply.Spent {
		notes = append(notes, "spent")
	}
	if reply.DirectMx {
		notes = append(notes, "direct MX")
	}
	if !reply.NetworkKnown {
		notes = append(notes, "the network's status could not be read")
	}
	line := "mail:       " + state
	if 0 < len(notes) {
		line += " (" + strings.Join(notes, ", ") + ")"
	}
	lines = append(lines, line)
	receiver := "not receiving"
	switch {
	case reply.ApprovalId != nil:
		receiver = fmt.Sprintf("waiting for approval: run ur approve %s on another approval-capable device", reply.ApprovalId)
	case reply.Serving:
		receiver = "receiving"
	case reply.Receiving:
		receiver = "starting"
	}
	if reply.Problem != "" && reply.ApprovalId == nil && !reply.Serving {
		receiver += ": " + reply.Problem
	}
	lines = append(lines, "receiver:   "+receiver)
	if reply.Sender != nil {
		sender := "not sending"
		if reply.Sender.Running {
			sender = "sending"
		} else if reply.Sender.Problem != "" {
			sender += ": " + reply.Sender.Problem
		}
		lines = append(lines, "sender:     "+sender)
	}
	if reply.Prompt != "" {
		lines = append(lines, "note:       "+reply.Prompt)
	}
	if reply.IndexerNotice != nil {
		lines = append(lines, "note:       "+sidecar.HarnessSanitizeLine(reply.IndexerNotice.Text()))
	}
	return lines
}

// ur status's mail lines: the only or picked network's, once mail is on; nothing from a daemon that runs no mail.
func printUrStatusMail(ctx context.Context, cli *urCli) {
	reply := &urMailStatusReply{}
	if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{}, false, reply); err != nil || !reply.Enabled {
		return
	}
	for _, line := range formatUrMailStatus(reply) {
		cli.printf("%s\n", line)
	}
	records := &sidecar.MailRecords{}
	if err := cli.callDaemon(ctx, urMethodMailRecords, &sidecar.MailRecordsRequest{Action: "read"}, false, records); err == nil {
		if count := urMailFixCount(records); count > 0 {
			word := "fixes"
			if count == 1 {
				word = "fix"
			}
			cli.printf("Mail records: %d %s · ur mail records fix\n", count, word)
		}
	}
}
