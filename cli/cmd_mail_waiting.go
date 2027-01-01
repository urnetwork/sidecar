// Mail off on this computer, and mail that waits to go out (§15.5, §14.5; owner decisions 1148, 1152):
//
//	ur mail disable [--network=<net>]
//	    this computer receives no more mail and sends none outside the network, asked on /dev/tty. Mail stays on for the
//	    network's other devices, and ur mail enable turns it on here again
//	ur mail waiting [--json] [--network=<net>]
//	    the person's own mail that has not gone out yet, the newest first, each with the id that cancel takes
//	ur mail cancel <send_id> [--network=<net>]
//	    takes one of them back, asked on /dev/tty, as the apps do while it waits
//
// They call the daemon methods a desktop app calls (mail_send_daemon.go), so what may be stopped or taken back is
// decided there.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The usage of the commands above, which cmd_mail.go's holds.
const urMailWaitingUsage = "  ur mail disable [--network=<net>]\n" +
	"  ur mail waiting [--json] [--network=<net>]\n" +
	"  ur mail cancel <send_id> [--network=<net>]"

// The send is not in the outbox any more.
var errUrMailNotWaiting = errors.New("this mail doesn't wait any more, so it can't be taken back: ur mail waiting lists what does")

func runUrMailDisable(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	status := &urMailStatusReply{}
	if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{Network: network}, false, status); err != nil {
		return err
	}
	if status.OffHere {
		cli.printf("mail is off on this computer already: ur mail enable turns it on\n")
		return nil
	}
	params := &sidecar.DaemonMailNetworkParams{Network: network}
	question := "Turn mail off on this computer? It then receives none, and sends none to addresses outside the network. "
	if status.noProver() {
		question = "Turn mail off on this computer? It then receives none. "
	}
	others := &sidecar.DaemonMailOtherReceiversReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailOtherReceivers, params, false, others); err != nil {
		return err
	}
	switch sidecar.MailOtherReceivers(others.Others) {
	case sidecar.MailOtherReceiversSome:
		question += "Another of the network's devices goes on receiving."
	case sidecar.MailOtherReceiversNone:
		question += "No other device receives the network's mail, so its senders try again for some days and then give up."
	default:
		question += "If no other device receives the network's mail, its senders try again for some days and then give up."
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonMailDisableReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailDisable, params, true, reply); err != nil {
		return err
	}
	cli.printf("mail is off on this computer: ur mail enable turns it on again\n")
	if reply.PermissionStands {
		fmt.Fprintf(cli.stderr, "Your other devices can't see that yet: ur tells them once it reaches the network.\n")
	}
	// it is off already, so a list that can't be read only leaves the hint out
	if sends, err := urMailWaitingSends(ctx, cli, network); err == nil && 0 < len(sends) {
		cli.printf("mail of yours still waits to go out (%d): ur mail waiting lists it\n", len(sends))
	}
	return nil
}

// The person's mail that waits, the newest first.
func urMailWaitingSends(ctx context.Context, cli *urCli, network string) ([]*sidecar.DaemonMailWaitingSend, error) {
	reply := &sidecar.DaemonMailWaitingSendsReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailWaitingSends, &sidecar.DaemonMailNetworkParams{Network: network}, false, reply); err != nil {
		return nil, err
	}
	sends := []*sidecar.DaemonMailWaitingSend{}
	for _, send := range reply.Sends {
		if send != nil {
			sends = append(sends, send)
		}
	}
	return sends, nil
}

// send's recipients and subject as a person reads them.
func urMailWaitingWords(send *sidecar.DaemonMailWaitingSend) string {
	subject := send.Subject
	if strings.TrimSpace(subject) == "" {
		subject = "(no subject)"
	}
	return sidecar.HarnessSanitizeLine(fmt.Sprintf("to %s: %s", strings.Join(send.Recipients, ", "), subject))
}

func runUrMailWaiting(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	sends, err := urMailWaitingSends(ctx, cli, network)
	if err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, &sidecar.DaemonMailWaitingSendsReply{Sends: sends})
	}
	clock := cli.mailClock(ctx, network)
	for _, send := range sends {
		cli.printf("%s  %s  %s\n", send.SendId, clock.message(uint64(max(send.CreateTimeMillis, 0))), urMailWaitingWords(send))
	}
	if 0 < len(sends) {
		cli.printf("ur mail cancel <send_id> takes one back\n")
		return nil
	}
	// a paired device's receiver holds what waits and lists it there alone
	place := &sidecar.MailPlace{}
	if err := cli.callDaemon(ctx, urMethodMailPlace, &urNetworkParams{Network: network}, false, place); err != nil {
		return err
	}
	if place.Kind == sidecar.MailPlaceRemote {
		cli.printf("your mail goes out from %s: ur mail waiting there lists what waits\n", sidecar.HarnessSanitizeLine(urMailPlaceReceiverName(place.Receiver)))
		return nil
	}
	cli.printf("no mail waits to go out\n")
	return nil
}

func runUrMailCancel(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	sendId, err := sidecar.ParseId(urOptionString(options, "<send_id>"))
	if err != nil || sendId == (sidecar.Id{}) {
		return errors.New("ur mail cancel takes the id that ur mail waiting shows")
	}
	sends, err := urMailWaitingSends(ctx, cli, network)
	if err != nil {
		return err
	}
	// a paired device lists none, and its receiver may still take this one back
	question := "Take this mail back? What hasn't gone out yet is never sent."
	for _, send := range sends {
		if send.SendId == sendId {
			question = fmt.Sprintf("Take back the mail %s? What hasn't gone out yet is never sent.", urMailWaitingWords(send))
		}
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonMailSendResultReply{}
	err = cli.callDaemon(ctx, sidecar.DaemonMethodMailCancelSend, &sidecar.DaemonMailSendResultParams{Network: network, SendId: &sendId}, true, reply)
	if err != nil {
		if strings.Contains(err.Error(), sidecar.ErrMailSendNotWaiting.Error()) || strings.Contains(err.Error(), sidecar.ErrMailSendUnknown.Error()) {
			return errUrMailNotWaiting
		}
		return err
	}
	stopped, gone := []string{}, []string{}
	for _, domain := range reply.Domains {
		if domain == nil {
			continue
		}
		switch sidecar.SmtpOutcomeKind(domain.Outcome) {
		case sidecar.SmtpOutcomeCancelled:
			stopped = append(stopped, domain.Domain)
		case sidecar.SmtpOutcomeSent:
			gone = append(gone, domain.Domain)
		}
	}
	line := "taken back"
	if 0 < len(stopped) {
		line += ": nothing goes to " + strings.Join(stopped, ", ")
	}
	cli.printf("%s\n", sidecar.HarnessSanitizeLine(line))
	if 0 < len(gone) {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine("sent already, before you took it back: "+strings.Join(gone, ", ")))
	}
	return nil
}
