// ur mail (§15.6, §15.15; MAIL-M7-17): a network's mail, which the daemon's mail component runs and keeps the daemon up
// while it is on (§5.8).
//
//	ur mail enable [--network=<net>]   turns mail on: mailcfg, this device's member's mailbox and its RepoAdmin, then
//	                                   POST /mail/enable, which turns on the network's mail records (§12)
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
//	ur mail address add, ls, rm        the network's addresses; add turns mail on first (cmd_mail_address.go)
//	ur mail ls, unread, read, search   a mailbox's or category's messages (cmd_mail_read.go)
//	ur mail save                       the files of one message (cmd_mail_save.go)
//	ur mail send, reply                writes one (cmd_mail_write.go)
//	ur mail delete, block, blocked, unblock
//	                                   puts messages in Trash, and refuses a sender's mail (cmd_mail_change.go)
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
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur mail and ur status call.
const (
	urMethodMailEnable = "mail.enable"
	urMethodMailStatus = "mail.status"
)

func init() {
	registerUrCommand(&urCommand{
		name: "mail",
		usage: "  ur mail enable [--network=<net>]\n  ur mail status [--network=<net>]\n  ur mail credential [--network=<net>]\n" +
			"  ur mail recipients rm <alias> <recipient> [--network=<net>]\n  ur mail place [--network=<net>]\n  ur mail records [--network=<net>] [--check]\n  ur mail records fix [--network=<net>] [--dry-run] [--yes]\n" +
			"  ur mail indexer grant [--network=<net>]\n  ur mail indexer revoke [--network=<net>]\n" +
			urMailAddressUsage + "\n" + urMailMessagesUsage,
		examples: urMailExamples,
		summary:  "make a mail address, read, search, write and delete mail, block a sender, and check the network's records, status and credential",
		run:      runUrMail,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailMethods)
	urStatusSections = append(urStatusSections, printUrStatusMail)
}

// Another device filed the repo of the network's mail settings and never gave it a key, which that device alone can do.
var errUrMailBegunElsewhere = errors.New("another of the network's devices began to turn mail on and didn't finish: turn mail on again on that device")

// ur mail --help's examples. <id> is what ls and search show first on each line.
const urMailExamples = "  ur mail address add bo                          make the address bo, and turn mail on\n" +
	"  ur mail ls                                      the newest messages, each with its id\n" +
	"  ur mail read <id>                               one message\n" +
	"  ur mail save <id> --into=Downloads               the files it carries, into a folder\n" +
	"  ur mail search \"invoice march\"                 recent messages with these words; --older for all\n" +
	"  ur mail send --to=ada@example.com --subject=Hi  write a message and send it after a yes\n" +
	"  ur mail reply <id> --file=answer.txt            answer one with the text of a file\n" +
	"  ur mail block <id>                              refuse mail from this message's sender\n" +
	"  ur mail delete <id>                             put a message in Trash; --undo takes it out\n" +
	"  ur mail address rm bo                           remove the address bo\n" +
	"  ur mail status                                  whether mail arrives and goes out, and why not"

// The daemon's MailClient as the mail and id methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailClient interface {
	Enable(ctx context.Context) (*sidecar.MailEnabled, error)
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
	return running.StartMail()
}

// mail.enable's reply.
type urMailEnableReply struct {
	EnabledTimeMillis int64 `json:"enabled_time_ms"`
}

// mail.status's reply: the status, ids and flags only. Receiving to Problem are this device's receiver; Sender is its
// sender, nil from a daemon that says nothing of one, whose status then prints no sender line.
type urMailStatusReply struct {
	Enabled      bool        `json:"enabled"`
	NetworkKnown bool        `json:"network_known"`
	StorageFull  bool        `json:"storage_full,omitempty"`
	Spent        bool        `json:"spent,omitempty"`
	DirectMx     bool        `json:"direct_mx,omitempty"`
	Receiving    bool        `json:"receiving"`
	Listening    bool        `json:"listening"`
	Serving      bool        `json:"serving"`
	ApprovalId   *sidecar.Id `json:"approval_id,omitempty"`
	Refused      bool        `json:"refused,omitempty"`
	// Mail was turned off on this device.
	OffHere bool `json:"off_here,omitempty"`
	// This device is not one to receive now, and nothing is wrong with it: Problem says why.
	NotReceiver bool `json:"not_receiver,omitempty"`
	// When the permission to receive ends, 0 where it has no end.
	ReceiveEndTimeMillis int64              `json:"receive_end_time_ms,omitempty"`
	Problem              string             `json:"problem,omitempty"`
	Sender               *urMailSenderReply `json:"sender,omitempty"`
	// Whether the network may mail the internet: nil where its standing could not be read.
	Internet         *urMailInternetReply `json:"internet,omitempty"`
	MailIndexer      bool                 `json:"mail_indexer"`
	MailIndexerKnown bool                 `json:"mail_indexer_known"`
	Prompt           string               `json:"prompt,omitempty"`
	// What the network's rules want before the person here can have an address, nil for nothing.
	Rules *sidecar.MailRulesStatus `json:"rules,omitempty"`
}

// mail.status's sender part (sidecar.MailClientSenderStatus): whether this device's sender runs, and why not where it
// does not.
type urMailSenderReply struct {
	Running bool   `json:"running"`
	Problem string `json:"problem,omitempty"`
}

// Whether the network may mail the internet (§14.7, §21.7).
type urMailInternetReply struct {
	Allowed  bool                  `json:"allowed"`
	Standing sidecar.AbuseStanding `json:"standing"`
	// The person's account has a payment, or a verified email address or phone number.
	Verified bool `json:"verified"`
	// When it may, in milliseconds since the epoch, where time alone is in the way and the api says so.
	StartTimeMillis int64 `json:"start_time_ms,omitempty"`
}

// What standing lets the network mail, at now.
func urMailInternetReplyOf(standing *sidecar.AbuseStatus, now time.Time) *urMailInternetReply {
	if standing == nil {
		return nil
	}
	reply := &urMailInternetReply{Standing: standing.Standing, Verified: standing.Verified}
	if now.UnixMilli() < standing.InternetMailTimeMs {
		reply.StartTimeMillis = standing.InternetMailTimeMs
	}
	switch standing.Standing {
	case sidecar.AbuseStandingStandard, sidecar.AbuseStandingTrusted, sidecar.AbuseStandingRestricted:
		reply.Allowed = standing.Verified && reply.StartTimeMillis == 0
	}
	return reply
}

// When the network can mail the internet, in one sentence, "" where it can now.
func urMailInternetWords(reply *urMailInternetReply) string {
	const (
		subject = "mail to addresses outside the network "
		verify  = "once your account has a verified email address or phone number, or a payment"
	)
	switch {
	case reply == nil || reply.Allowed:
		return ""
	case reply.StartTimeMillis != 0 && !reply.Verified:
		return subject + "can go out from " + urMailTime(uint64(reply.StartTimeMillis)) + ", " + verify
	case reply.StartTimeMillis != 0:
		return subject + "can go out from " + urMailTime(uint64(reply.StartTimeMillis))
	case !reply.Verified:
		return subject + "can go out " + verify
	case reply.Standing == sidecar.AbuseStandingProbation:
		return subject + "can go out once the network is 7 days old and its mail has been on for 24 hours"
	}
	return subject + "is stopped"
}

// The reply of status.
func urMailStatusReplyOf(status *sidecar.MailClientStatus) *urMailStatusReply {
	reply := &urMailStatusReply{
		Enabled:          status.Enabled,
		Receiving:        status.Receiver.Running,
		Listening:        status.Receiver.Listening,
		Serving:          status.Receiver.Serving,
		ApprovalId:       status.Receiver.ApprovalId,
		Refused:          status.Receiver.Refused,
		OffHere:          status.DisabledHere,
		NotReceiver:      status.Receiver.NotReceiver,
		Problem:          status.Receiver.Problem,
		Sender:           &urMailSenderReply{Running: status.Sender.Running, Problem: status.Sender.Problem},
		MailIndexer:      status.MailIndexer,
		Internet:         urMailInternetReplyOf(status.Standing, time.Now()),
		MailIndexerKnown: status.MailIndexerKnown,
		Prompt:           status.Prompt,
		Rules:            status.Rules,
	}
	if !status.Receiver.GrantEndTime.IsZero() {
		reply.ReceiveEndTimeMillis = status.Receiver.GrantEndTime.UnixMilli()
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

// The settings each network's mail starts on, nil for the defaults. No release sets it; a test's build of ur does, since
// its DNS isn't the internet's.
var urMailSettings func() *sidecar.MailSettings

// Attaches mail to the existing network at startup or to a newly enrolled or paired network.
func startUrHostedMail(running *sidecar.Sidecar) {
	if urMailSettings != nil {
		if _, err := running.MailWith(urMailSettings()); err != nil {
			fmt.Fprintf(os.Stderr, "ur: a network's mail did not start: %v\n", err)
			return
		}
	}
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
			Name:    urMethodMailEnable,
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
				enabled, err := client.Enable(ctx)
				if errors.Is(err, sidecar.ErrMailConfigUnseated) {
					return nil, errUrMailBegunElsewhere
				}
				if err != nil {
					return nil, err
				}
				return &urMailEnableReply{EnabledTimeMillis: enabled.EnabledTime.UnixMilli()}, nil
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

// Runs a mail command and says what it means for mail that no ur was running to take it, or that none could be started.
func runUrMail(ctx context.Context, cli *urCli, options docopt.Opts) error {
	cli.daemonStarted = func() {
		fmt.Fprintf(cli.stderr, "ur wasn't running on this computer, so it was started. Mail sent meanwhile arrives when its senders try again.\n")
	}
	defer func() { cli.daemonStarted = nil }()
	err := runUrMailCommand(ctx, cli, options)
	var noDaemon *urNoDaemonError
	if errors.As(err, &noDaemon) {
		return fmt.Errorf("ur isn't running on this computer, so no mail arrives here. Senders try again later. %w", err)
	}
	return err
}

func runUrMailCommand(ctx context.Context, cli *urCli, options docopt.Opts) error {
	// before the messages' own ls
	if options["address"] == true {
		return runUrMailAddress(ctx, cli, options)
	}
	if ran, err := runUrMailMessages(ctx, cli, options); ran {
		return err
	}
	network := urOptionString(options, "--network")
	switch {
	case options["records"] == true:
		return runUrMailRecords(ctx, cli, options)
	case options["enable"] == true:
		reply := &urMailEnableReply{}
		if err := cli.callDaemon(ctx, urMethodMailEnable, &urNetworkParams{Network: network}, true, reply); err != nil {
			return err
		}
		cli.printf("mail is on for the network; the daemon stays up while it is\n")
		return nil
	case options["status"] == true:
		reply := &urMailStatusReply{}
		if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{Network: network}, false, reply); err != nil {
			return err
		}
		for _, line := range formatUrMailStatus(reply, urMailReceiverApproval(ctx, cli, reply)) {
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
	return errors.New("ur mail takes address add, address ls, address rm, ls, unread, read, search, send, reply, delete, block, blocked, unblock, enable, status, credential, recipients rm, records, place, indexer grant or indexer revoke")
}

// urApproveWhere's words for the approval that the receiver waits for, "" for none.
func urMailReceiverApproval(ctx context.Context, cli *urCli, reply *urMailStatusReply) string {
	if reply.ApprovalId == nil {
		return ""
	}
	return urApproveWhere(ctx, cli, *reply.ApprovalId)
}

// The status as a person reads it. approveWhere is urMailReceiverApproval's.
func formatUrMailStatus(reply *urMailStatusReply, approveWhere string) []string {
	lines := []string{}
	state := "off"
	if reply.Enabled {
		state = "on"
	}
	notes := []string{}
	if reply.OffHere {
		notes = append(notes, "off on this device: ur mail enable turns it on")
	}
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
		receiver = "waiting for approval: run " + approveWhere
	case reply.Refused:
		receiver = "refused: ur mail enable asks again"
	case reply.Serving && reply.ReceiveEndTimeMillis != 0:
		receiver = "receiving until " + time.UnixMilli(reply.ReceiveEndTimeMillis).UTC().Format(time.RFC3339) + ", as an admin's rule allows"
	case reply.Serving:
		receiver = "receiving until mail is turned off here (ur mail disable)"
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
	if words := urMailInternetWords(reply.Internet); words != "" {
		lines = append(lines, "internet:   "+words)
	}
	if words := urMailRulesWords(reply.Rules); words != "" {
		lines = append(lines, "rules:      "+words)
	}
	if reply.Prompt != "" {
		lines = append(lines, "note:       "+reply.Prompt)
	}
	return lines
}

// Why the person here can have no address yet, and what changes it; "" where nothing is in the way.
func urMailRulesWords(rules *sidecar.MailRulesStatus) string {
	const older = "this network is older than mail's rules, so nobody can have an address in it yet"
	switch {
	case rules == nil:
		return ""
	case rules.On:
		return "this network's own policy gives you no address: an Owner or Admin adds a rule for mail:autogroup:self to it"
	case rules.ServicesLack:
		return older + ", and URnetwork's servers can't take the rules yet: try again later"
	case !rules.MayTurnOn && !rules.Admin:
		return older + ": an Owner or Admin turns them on, once"
	}
	words := older + ": ur admin settings --feature mail_rules turns them on, once"
	if pausing := len(rules.PausingSidecarIds); 0 < pausing {
		more := ""
		if rules.PausingMore {
			more = "at least "
		}
		words += fmt.Sprintf("; devices that stop until they are updated: %s%d", more, pausing)
	}
	return words
}

// ur status's mail lines: the only or picked network's, once mail is on; nothing from a daemon that runs no mail.
func printUrStatusMail(ctx context.Context, cli *urCli) {
	reply := &urMailStatusReply{}
	if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{}, false, reply); err != nil || !reply.Enabled {
		return
	}
	for _, line := range formatUrMailStatus(reply, urMailReceiverApproval(ctx, cli, reply)) {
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
