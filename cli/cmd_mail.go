// ur mail (§15.6, §15.15; MAIL-M7-17): a network's mail, which the daemon's mail component runs and keeps the daemon up
// while it is on (§5.8).
//
//	ur mail enable [--network=<net>]   asks on /dev/tty, then turns mail on: mailcfg, this device's member's mailbox and
//	                                   its RepoAdmin, their statements filed by that yes, then POST /mail/enable, which
//	                                   turns on the network's mail records (§12). Where another device began that and
//	                                   never finished, asks on /dev/tty whether this one starts again in its place, and
//	                                   on a Community network whose mail another device has, whether that one is gone
//	ur mail enable --here [--network=<net>]
//	                                   asks on /dev/tty, then makes this device the Community network's receiver, its
//	                                   store holding a new mailbox: for a network whose receiving device is gone, and
//	                                   refused while another of its devices still receives (§15.4)
//	ur mail disable [--network=<net>]  asks on /dev/tty, then turns mail off on this device alone (cmd_mail_waiting.go);
//	                                   for the whole network it is ur admin mail disable (owner decision 1166)
//	ur mail status [--network=<net>]   the network's mail status, this device's receiver and sender, each with why it
//	                                   does not run where it does not, and §15.6's prompt for a desktop, NAS or VPS
//	                                   indexer while none stands
//	ur mail credential [--network=<net>]
//	                                   the network's IMAP and submission credential, shown once on the terminal
//	                                   (cmd_mail_credential.go)
//	ur mail recipients rm <alias> <recipient> [--network=<net>]
//	                                   removes an approved recipient, asked on /dev/tty (cmd_mail_recipients.go)
//	ur mail tls [--network=<net>]      the domains the person lets mail go to without an authenticated mail server
//	ur mail tls allow <domain> --until=<date> [--network=<net>]
//	                                   allows one, asked on /dev/tty and approved (cmd_mail_tls.go)
//	ur mail tls end <domain> [--network=<net>]
//	                                   ends one before its time, asked on /dev/tty
//	ur mail place [--network=<net>]    where this device's mail is on a Community network: its own store, the
//	                                   receiver it is paired with, or a receiver it is not (cmd_mail_place.go)
//	ur mail address add, ls, rm        the network's addresses; add turns mail on first (cmd_mail_address.go)
//	ur mail ls, unread, read, search   a mailbox's or category's messages (cmd_mail_read.go)
//	ur mail save                       the files of one message (cmd_mail_save.go)
//	ur mail send, reply                writes one (cmd_mail_write.go)
//	ur mail delete, block, blocked, cleanup, unblock, rule, keep
//	                                   puts messages in Trash, and refuses a sender's mail (cmd_mail_change.go)
//
// `ur status` prints a mail line from the same method for each hosted network, and the prompt while it holds. The
// design names the commands' flags nowhere: --network is this file's, as cli/UI.md records (plan-CORE-cli-ui-missing).
// Nothing here prints an address or an alias but to the person's own terminal, and nothing logs one (I-13).

package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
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
		usage: "  ur mail enable [--here] [--network=<net>]\n  ur mail disable [--network=<net>]\n  ur mail status [--network=<net>]\n  ur mail credential [--network=<net>]\n" +
			"  ur mail recipients rm <alias> <recipient> [--network=<net>]\n  ur mail place [--network=<net>]\n  ur mail records [--network=<net>] [--check]\n  ur mail records fix [--network=<net>] [--dry-run] [--yes]\n" +
			"  ur mail indexer [--network=<net>]\n  ur mail indexer grant [--network=<net>]\n  ur mail indexer revoke [--network=<net>]\n" +
			urMailTlsUsage + "\n" + urMailWaitingUsage + "\n" + urMailDeletionsUsage + "\n" + urMailAddressUsage + "\n" + urMailMessagesUsage,
		examples: urMailExamples,
		summary:  "make a mail address, read, search, write and delete mail, block a sender, and check the network's records, status and credential",
		run:      runUrMail,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailMethods)
	urStatusSections = append(urStatusSections, printUrStatusMail)
}

var (
	// Another device began the network's mail and left it with no key: that device goes on with it, or a person has this
	// one start again (turnOnUrMail).
	errUrMailBegunElsewhere = errors.New("another of the network's devices began to turn mail on and didn't finish: turn mail on again on that device, or run ur mail enable in a terminal here")
	// The same, where this device may not start again.
	errUrMailBegunNotHere = errors.New("another of the network's devices began to turn mail on and didn't finish: turn mail on again on that device, or on one of an owner or admin")
	// Another device has the mail's key, and this one waits for it.
	errUrMailNoKey = errors.New("this device waits for the key of the network's mail, which another of the network's devices gives it: turn one on, then try again")
	// What the person said yes to isn't there any more: that device finished it, or another one began again.
	errUrMailChanged = errors.New("what the other device left has changed, so nothing was done: run ur mail enable again")
	// An Owner or Admin turned mail off for everybody, which no device's own ur mail enable takes back.
	errUrMailTurnedOff = errors.New("mail is off for the whole network: an Owner or Admin turned it off, and one of them turns it on again with ur admin mail enable")
	// The person said no.
	errUrMailStaysOff = errors.New("mail stays off")
	// Another device of a Community network has its mail (askUrMailReceiveHere).
	errUrMailReceivedElsewhere = errors.New("another of the network's devices has its mail: read it there, or if that device is gone for good, run ur mail enable in a terminal here")
	errUrMailNotReceivedHere   = errors.New("nothing was changed: another of the network's devices has its mail")
	// The core refused the choice of this device.
	errUrMailReceiveNotHere = errors.New("this device can't receive the network's mail now, and nothing was changed: another of its devices still receives, or this one doesn't hold the network's storage. Turn mail off on that device, or try again once this one is online")
)

// ur mail --help's examples. <id> is what ls, search and waiting show first on each line.
const urMailExamples = "  ur mail address add bo                          make the address bo, and turn mail on\n" +
	"  ur mail ls                                      the newest messages, each with its id\n" +
	"  ur mail read <id>                               one message\n" +
	"  ur mail save <id> --into=Downloads               the files it carries, into a folder\n" +
	"  ur mail search \"invoice march\"                 recent messages with these words; --older for all\n" +
	"  ur mail send --to=<address> --subject=Hi        write a message and send it after a yes\n" +
	"  ur mail reply <id> --file=answer.txt            answer one with the text of a file\n" +
	"  ur mail block <id>                              refuse mail from this message's sender\n" +
	"  ur mail cleanup                                 go through the senders worth a look, one by one\n" +
	"  ur mail spam                                    what looks for spam, and whom your reports tell\n" +
	"  ur mail delete <id>                             put a message in Trash; --undo takes it out\n" +
	"  ur mail waiting                                 your mail that has not gone out yet, each with its id\n" +
	"  ur mail cancel <id>                             take one of them back\n" +
	"  ur mail address rm bo                           remove the address bo\n" +
	"  ur mail disable                                 receive no more mail on this computer\n" +
	"  ur mail status                                  whether mail arrives and goes out, and why not"

// Said where the daemon's status says that it has no prover, as an ephemeral one's does.
const urMailNoProver = "ur with --ephemeral can't send mail to addresses outside the network. Mail inside the network works"

// What ur mail enable asks before it makes anything.
const urMailEnableQuestion = "Turn mail on for your network? It makes the network's mail settings and your mailbox, and the daemon stays up while mail is on."

// What ur mail enable --here asks before it makes a mailbox beside one a lost device held.
const urMailHereQuestion = "Receive your network's mail on this device from now on? Do this only when the device that received it is gone: this one starts a new mailbox, and mail kept only on the other device stays there."

// The daemon's MailClient as the mail and id methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailClient interface {
	EnableFiledBy(ctx context.Context, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailEnabled, error)
	EnableOverFiledBy(ctx context.Context, repoId sidecar.Id, origin sidecar.SidecarActOrigin, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailEnabled, error)
	ChooseReceiverFiledBy(ctx context.Context, origin sidecar.SidecarActOrigin, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailEnabled, error)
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
	return startUrMailClient(running)
}

// A target whose confirmed mail commands file statements on the network they name.
type urMailStatementTarget interface {
	mailStatements(ctx context.Context, network string) (sidecar.EvsFileStatementFunction, error)
}

// The poster of the person's yes on network, picked as mailClient picks it.
func (self *urDaemonNetwork) mailStatements(ctx context.Context, network string) (sidecar.EvsFileStatementFunction, error) {
	running, err := self.mailSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.ConfirmedStatements(self.presenceCheck(ctx, running)), nil
}

// The poster of a confirmed mail command over target, nil where the target has none, which leaves the client's own.
func urMailStatements(ctx context.Context, target any, network string) (sidecar.EvsFileStatementFunction, error) {
	if statements, ok := target.(urMailStatementTarget); ok {
		return statements.mailStatements(ctx, network)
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

// mail.enable's params. Over is the repo another device left unfinished that the person said to replace, as mail.status
// names it.
// ReceiveHere is the person's choice of this device on Community, once the one that received mail is gone
// (MailClient.ChooseReceiverHere).
type urMailEnableParams struct {
	Network     string      `json:"network,omitempty"`
	Over        *sidecar.Id `json:"over,omitempty"`
	ReceiveHere bool        `json:"receive_here,omitempty"`
}

// mail.enable's reply.
type urMailEnableReply struct {
	EnabledTimeMillis int64 `json:"enabled_time_ms"`
}

// mail.status's reply: the status, ids and flags only. Receiving to Problem are this device's receiver; Sender is its
// sender, nil from a daemon that says nothing of one, whose status then prints no sender line.
type urMailStatusReply struct {
	Enabled      bool `json:"enabled"`
	NetworkKnown bool `json:"network_known"`
	StorageFull  bool `json:"storage_full,omitempty"`
	Spent        bool `json:"spent,omitempty"`
	DirectMx     bool `json:"direct_mx,omitempty"`
	Receiving    bool `json:"receiving"`
	Listening    bool `json:"listening"`
	Serving      bool `json:"serving"`
	// While it starts, when mail comes in, 0 where that isn't known.
	ServeTimeMillis int64       `json:"serve_time_ms,omitempty"`
	ApprovalId      *sidecar.Id `json:"approval_id,omitempty"`
	Refused         bool        `json:"refused,omitempty"`
	// Mail was turned off on this device.
	OffHere bool `json:"off_here,omitempty"`
	// When an Owner or Admin turned mail off for the whole network, 0 where none did or it is on again.
	TurnedOffTimeMillis int64 `json:"turned_off_time_ms,omitempty"`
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
	// What the member is told of an indexer enclave that reads their incoming mail (DESIGN-COMPUTE §11.10).
	IndexerNotice *sidecar.MailIndexerNotice `json:"indexer_notice,omitempty"`
	// The mail apps on other computers that connect without post-quantum protection, or were refused for their TLS
	// (Daemon.MailApps, which the daemon sets).
	MailApps []*sidecar.MailAppConnection `json:"mail_apps,omitempty"`
	// The receiver's MailClientReceiverStatus.OlderTlsSessionCount.
	OlderTlsSessionCount uint64 `json:"older_tls_session_count,omitempty"`
	// What the network's rules want before the person here can have an address, nil for nothing.
	Rules *sidecar.MailRulesStatus `json:"rules,omitempty"`
	// What another device began of turning mail on and never finished, nil for nothing.
	Unfinished *urMailUnfinishedReply `json:"unfinished,omitempty"`
	// Where the trash isn't emptied as promised, nil where it is.
	Trash *urMailTrashReply `json:"trash,omitempty"`
}

// mail.status's part of the trash (sidecar.MailTrashStatus).
type urMailTrashReply struct {
	// a sidecar.MailTrashLeft* value, "" where every message due is erased but those of UnerasedCount
	Left string `json:"left,omitempty"`
	// since when, 0 where Left is ""
	SinceTimeMillis int64 `json:"since_time_ms,omitempty"`
	// the deleted messages that could not be erased whole
	UnerasedCount int `json:"unerased_count,omitempty"`
}

// The trash's lines of ur mail status, with what the person can do.
func (self *urMailTrashReply) words() []string {
	words := []string{}
	if self.Left != "" {
		line := "not emptied since " + urMailTime(uint64(max(self.SinceTimeMillis, 0))) + ": "
		switch self.Left {
		case sidecar.MailTrashLeftClock:
			line += "this device's clock is ahead. Set it right, and the trash is emptied within minutes"
		case sidecar.MailTrashLeftOffline:
			line += "this device hasn't reached URnetwork. Connect it to the internet"
		case sidecar.MailTrashLeftBusy:
			line += "an erasure waits for its turn. It goes on by itself"
		case sidecar.MailTrashLeftQueued:
			line += "a change waits on this device for the network's storage. Turn on the device that holds the storage"
		case sidecar.MailTrashLeftUnreadable:
			line += "a part of the mailbox can't be read on this device. Update ur on it"
		default:
			line += "an error, which the log names. It is tried again every few minutes"
		}
		words = append(words, line)
	}
	switch {
	case self.UnerasedCount == 1:
		words = append(words, "1 deleted message couldn't be erased completely. It is tried again every day")
	case 1 < self.UnerasedCount:
		words = append(words, strconv.Itoa(self.UnerasedCount)+" deleted messages couldn't be erased completely. They are tried again every day")
	}
	return words
}

// mail.status's part of what another device left (sidecar.MailUnfinished).
type urMailUnfinishedReply struct {
	RepoId sidecar.Id `json:"repo_id"`
	// the name of the device that began it, "" where none is known
	Device string `json:"device,omitempty"`
	// whether this device may start again in its place
	MayReplace bool `json:"may_replace,omitempty"`
}

// The device that began it, as a sentence starts with it.
func (self *urMailUnfinishedReply) device() string {
	if self.Device == "" {
		return "Another of the network's devices"
	}
	return sidecar.HarnessSanitizeLine(self.Device)
}

// mail.status's sender part (sidecar.MailClientSenderStatus): whether this device's sender runs, and why not where it
// does not.
type urMailSenderReply struct {
	Running bool   `json:"running"`
	Problem string `json:"problem,omitempty"`
	// It can't prove a mail to an address outside the network, so none goes out from here.
	NoProver bool `json:"no_prover,omitempty"`
}

// Whether the reply says that this device sends nothing outside the network because it can't prove it.
func (self *urMailStatusReply) noProver() bool {
	return self.Sender != nil && self.Sender.NoProver
}

// Why mail to addresses outside the network doesn't go out, in one sentence, "" where it does.
func (self *urMailStatusReply) outsideWords() string {
	if self.noProver() {
		return urMailNoProver
	}
	return urMailInternetWords(self.Internet)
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
		Sender:           &urMailSenderReply{Running: status.Sender.Running, Problem: status.Sender.Problem, NoProver: status.Sender.NoProver},
		MailIndexer:      status.MailIndexer,
		Internet:         urMailInternetReplyOf(status.Standing, time.Now()),
		MailIndexerKnown: status.MailIndexerKnown,
		Prompt:           status.Prompt,
		Rules:            status.Rules,
		IndexerNotice:    status.IndexerNotice,

		OlderTlsSessionCount: status.Receiver.OlderTlsSessionCount,
	}
	if !status.Receiver.ServeTime.IsZero() {
		reply.ServeTimeMillis = status.Receiver.ServeTime.UnixMilli()
	}
	if !status.Receiver.GrantEndTime.IsZero() {
		reply.ReceiveEndTimeMillis = status.Receiver.GrantEndTime.UnixMilli()
	}
	if status.Network != nil {
		reply.NetworkKnown = true
		reply.StorageFull = status.Network.StorageFull
		reply.Spent = status.Network.Spent
		reply.DirectMx = status.Network.DirectMx
		if !status.Network.TurnedOffTime.IsZero() {
			reply.TurnedOffTimeMillis = status.Network.TurnedOffTime.UnixMilli()
		}
	}
	if unfinished := status.Unfinished; unfinished != nil {
		reply.Unfinished = &urMailUnfinishedReply{RepoId: unfinished.RepoId, Device: unfinished.Device, MayReplace: unfinished.MayReplace}
	}
	if trash := status.Trash; trash != nil {
		reply.Trash = &urMailTrashReply{Left: trash.Left, UnerasedCount: trash.UnerasedCount}
		if !trash.SinceTime.IsZero() {
			reply.Trash.SinceTimeMillis = trash.SinceTime.UnixMilli()
		}
	}
	return reply
}

// Attaches a hosted network's mail (attachUrHostedMail) beside the rest of its start, logging why where it cannot.
func startUrHostedMail(ctx context.Context, running *sidecar.Sidecar, log sidecar.Logger) {
	go func() {
		if err := attachUrHostedMail(ctx, running); err != nil && ctx.Err() == nil && !errors.Is(err, sidecar.ErrSidecarClosed) {
			log.Warningf("[ur]a network's mail did not start: %s", err)
		}
	}()
}

// Attaches a hosted network's mail as soon as its Sidecar holds an identity, so a network with mail on receives, and
// keeps the daemon up, from then on (§5.8), and not only from the first command or page that asks for mail: at the
// daemon's start, at the unlock where the keychain was locked then, and as an enrollment or an app's pairing lands. The
// wait ends with ctx or the Sidecar.
func attachUrHostedMail(ctx context.Context, running *sidecar.Sidecar) error {
	for {
		if _, err := running.AwaitIdentity(ctx); err != nil {
			return err
		}
		_, err := startUrMailClient(running)
		if err == nil || running.Identity() != nil {
			return err
		}
		// the keychain was locked in between
	}
}

// The settings each network's mail starts on, nil for the defaults. No release sets it; a test's build of ur does, since
// its DNS isn't the internet's.
var urMailSettings func() *sidecar.MailSettings

// A network's mail with its component attached, made on urMailSettings by whoever asks first: its start or a command.
func startUrMailClient(running *sidecar.Sidecar) (*sidecar.MailClient, error) {
	if urMailSettings != nil {
		if _, err := running.MailWith(urMailSettings()); err != nil {
			return nil, err
		}
	}
	return running.StartMail()
}

// The mail methods over target, when it hosts Sidecars.
func urMailMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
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
				statements, err := urMailStatements(ctx, target, params.Network)
				if err != nil {
					return nil, err
				}
				var enabled *sidecar.MailEnabled
				if params.ReceiveHere {
					enabled, err = client.ChooseReceiverFiledBy(ctx, sidecar.SidecarActConfirmed, statements)
				} else if params.Over != nil {
					enabled, err = client.EnableOverFiledBy(ctx, *params.Over, sidecar.SidecarActConfirmed, statements)
				} else {
					enabled, err = client.EnableFiledBy(ctx, statements)
				}
				// as the core says it, which an app reads too; turnOnUrMail has the words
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
				reply := urMailStatusReplyOf(status)
				// mail this device keeps itself: one that reads another's serves no mail app
				network, hosts := target.(*urDaemonNetwork)
				if own, ok := client.(*sidecar.MailClient); ok && hosts && network.daemon != nil {
					reply.MailApps = network.daemon.MailApps(own)
				}
				return reply, nil
			},
		},
	}
}

// Turns the network's mail on. Where another device began that and never finished, a person at the terminal is asked
// whether this one starts again in its place, for each repo that was left; with ask false, or no terminal, nobody is, and
// the error says what to do.
func turnOnUrMail(ctx context.Context, cli *urCli, network string, ask bool) error {
	return turnOnUrMailWith(ctx, cli, &urMailEnableParams{Network: network}, ask)
}

// turnOnUrMail with what the person chose already.
func turnOnUrMailWith(ctx context.Context, cli *urCli, params *urMailEnableParams, ask bool) error {
	network := params.Network
	for {
		err := cli.callDaemon(ctx, urMethodMailEnable, params, true, &urMailEnableReply{})
		switch {
		case err == nil:
			return nil
		case strings.Contains(err.Error(), sidecar.ErrMailBegunElsewhere.Error()):
		case strings.Contains(err.Error(), sidecar.ErrMailOnReceiver.Error()):
			if err := askUrMailReceiveHere(cli, ask); err != nil {
				return err
			}
			params.Over, params.ReceiveHere = nil, true
			continue
		case strings.Contains(err.Error(), sidecar.ErrMailReceiverChoice.Error()):
			return errUrMailReceiveNotHere
		case strings.Contains(err.Error(), sidecar.ErrMailConfigUnseated.Error()):
			return errUrMailNoKey
		case strings.Contains(err.Error(), sidecar.ErrMailNotUnfinished.Error()):
			return errUrMailChanged
		case strings.Contains(err.Error(), sidecar.ErrMailTurnedOff.Error()):
			return errUrMailTurnedOff
		default:
			return err
		}
		status := &urMailStatusReply{}
		if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{Network: network}, false, status); err != nil || status.Unfinished == nil {
			return errUrMailBegunElsewhere
		}
		unfinished := status.Unfinished
		if !unfinished.MayReplace {
			return errUrMailBegunNotHere
		}
		if !ask {
			return errUrMailBegunElsewhere
		}
		confirmed, err := confirmOnTty(cli, unfinished.device()+" began to turn mail on and didn't finish. No mail was kept there. Start again on this device?")
		if errors.Is(err, errUrNoTty) {
			return errUrMailBegunElsewhere
		}
		if err != nil {
			return err
		}
		if !confirmed {
			return errUrMailStaysOff
		}
		params.Over = &unfinished.RepoId
	}
}

// Mail is on and another device has it, which on Community one device receives and holds alone. Asks whether that device is
// gone, so that this one receives from now on: nil on a yes, and the core still refuses while another device receives.
func askUrMailReceiveHere(cli *urCli, ask bool) error {
	if !ask {
		return errUrMailReceivedElsewhere
	}
	confirmed, err := confirmOnTty(cli, "Mail is on already, and another of the network's devices has it. If that device is gone for good, this one can receive from now on. "+
		"The mail and the addresses that it held don't come along. Receive mail here?")
	if errors.Is(err, errUrNoTty) {
		return errUrMailReceivedElsewhere
	}
	if err != nil {
		return err
	}
	if !confirmed {
		return errUrMailNotReceivedHere
	}
	return nil
}

// What a mail command says once it waited in vain.
var errUrMailUnready = errors.New("mail isn't ready on this computer yet, and nothing was done. ur status says what it waits for")

// Whether err is the daemon's answer while a network's mail has nothing to work on, as in the first seconds after a
// start: it did nothing, so the same call can go again. A computer that isn't signed in answers with its reason beside it.
func isUrMailUnready(err error) bool {
	rpcErr := (*sidecar.DaemonRpcError)(nil)
	return errors.As(err, &rpcErr) && rpcErr.Message == sidecar.ErrMailUnbound.Error()
}

// Runs a mail command and says what it means for mail that no ur was running to take it, or that none could be started.
func runUrMail(ctx context.Context, cli *urCli, options docopt.Opts) error {
	cli.daemonStarted = func() {
		fmt.Fprintf(cli.stderr, "ur wasn't running on this computer, so it was started. Mail sent meanwhile arrives when its senders try again.\n")
	}
	cli.waitsForMail = true
	defer func() { cli.daemonStarted, cli.waitsForMail = nil, false }()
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
	// before the messages' own delete and keep
	if options["deletions"] == true {
		return runUrMailDeletions(ctx, cli, options)
	}
	if ran, err := runUrMailMessages(ctx, cli, options); ran {
		return err
	}
	network := urOptionString(options, "--network")
	switch {
	case options["records"] == true:
		return runUrMailRecords(ctx, cli, options)
	case options["enable"] == true:
		here, question := options["--here"] == true, urMailEnableQuestion
		if here {
			question = urMailHereQuestion
		}
		status := &urMailStatusReply{}
		if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{Network: network}, false, status); err == nil && status.TurnedOffTimeMillis != 0 {
			// a yes would change nothing
			return errUrMailTurnedOff
		}
		confirmed, err := confirmOnTty(cli, question)
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("mail is as it was\n")
			return nil
		}
		if err := turnOnUrMailWith(ctx, cli, &urMailEnableParams{Network: network, ReceiveHere: here}, true); err != nil {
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
		for _, line := range urMailIndexerNoticeSection(ctx, cli, network) {
			cli.printf("%s\n", line)
		}
		return nil
	case options["disable"] == true:
		return runUrMailDisable(ctx, cli, options)
	case options["waiting"] == true:
		return runUrMailWaiting(ctx, cli, options)
	case options["cancel"] == true:
		return runUrMailCancel(ctx, cli, options)
	case options["credential"] == true:
		return runUrMailCredential(ctx, cli, network)
	case options["recipients"] == true && options["rm"] == true:
		return runUrMailRecipientsRemove(ctx, cli, network, urOptionString(options, "<alias>"), urOptionString(options, "<recipient>"))
	case options["tls"] == true:
		return runUrMailTls(ctx, cli, options)
	case options["indexer"] == true:
		if options["grant"] != true && options["revoke"] != true {
			return runUrMailIndexerNotice(ctx, cli, network)
		}
		return runUrMailIndexer(ctx, cli, network, options["revoke"] == true)
	case options["place"] == true:
		return runUrMailPlace(ctx, cli, network)
	}
	return errors.New("ur mail takes address add, address ls, address rm, ls, unread, read, search, send, reply, delete, block, blocked, cleanup, unblock, rule, keep, waiting, cancel, deletions, enable, disable, status, credential, recipients rm, tls, tls allow, tls end, records, place, indexer, indexer grant or indexer revoke")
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
	switch {
	case reply.TurnedOffTimeMillis != 0:
		notes = append(notes, "an Owner or Admin turned it off for the whole network, and turns it on again with ur admin mail enable")
	case reply.OffHere:
		notes = append(notes, "off on this device: ur mail enable turns it on")
	}
	if reply.StorageFull {
		notes = append(notes, "storage full: receivers defer mail")
	}
	if reply.Spent {
		notes = append(notes, "balance used up: mail for storage at URnetwork is put off, and senders try again for days")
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
	if unfinished := reply.Unfinished; unfinished != nil {
		goesOn := "turn mail on again there"
		if unfinished.MayReplace {
			goesOn += ", or start again here: ur mail enable"
		}
		lines = append(lines, "unfinished: "+unfinished.device()+" began to turn mail on and didn't finish; "+goesOn)
	}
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
	case reply.Receiving && reply.ServeTimeMillis != 0:
		receiver = "starting: mail comes in from " + time.UnixMilli(reply.ServeTimeMillis).UTC().Format(time.RFC3339) + ", once this device's key is known everywhere; senders try again until then"
	case reply.Receiving:
		receiver = "starting"
	}
	if reply.Problem != "" && reply.ApprovalId == nil && !reply.Serving {
		receiver += ": " + reply.Problem
	}
	lines = append(lines, "receiver:   "+receiver)
	if 0 < reply.OlderTlsSessionCount {
		lines = append(lines, fmt.Sprintf("older TLS:  %d deliveries came without post-quantum protection, as the sending server's software lacks it", reply.OlderTlsSessionCount))
	}
	if reply.Sender != nil {
		sender := "not sending"
		if reply.Sender.Running {
			sender = "sending"
		} else if reply.Sender.NoProver {
			sender += ": " + urMailNoProver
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
	if reply.Trash != nil {
		for _, words := range reply.Trash.words() {
			lines = append(lines, "trash:      "+words)
		}
	}
	if reply.Prompt != "" {
		lines = append(lines, "note:       "+reply.Prompt)
	}
	if reply.IndexerNotice != nil {
		lines = append(lines, "note:       "+sidecar.HarnessSanitizeLine(reply.IndexerNotice.Text()))
	}
	for _, app := range reply.MailApps {
		lines = append(lines, "mail app:   "+sidecar.HarnessSanitizeLine(app.Text()))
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
	if lines := urMailIndexerNoticeSection(ctx, cli, ""); len(lines) != 0 {
		// that there is one and who can read there. The rest is a command away
		cli.printf("%s · ur mail indexer\n%s\n", lines[0], lines[1])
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
