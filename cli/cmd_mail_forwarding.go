// The person's forwarding from a terminal, over mail.forward, which the daemon takes from the person alone:
//
//	ur mail forwarding [--json] [--network=<net>]
//	    where mail goes on to, whose mail does, how many went today, and why it is paused
//	ur mail forwarding to <address> --of=<source>... [--network=<net>]
//	    sends a code to an address outside the network, once that is confirmed on /dev/tty. --of takes one of the
//	    person's addresses, whole, or a category by its address or label
//	ur mail forwarding code <code> [--network=<net>]
//	    takes the code, and forwarding is on
//	ur mail forwarding change --of=<source>... [--network=<net>]
//	    whose mail goes on from now, in place of what stood
//	ur mail forwarding off [--network=<net>]
//	    ends it, and drops a code that waits
//
// ur mail forward <message> is another thing: it sends one message on.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var errUrMailForwardingAnswer = errors.New("the daemon did not say what stands: ur mail forwarding shows it")

// The core's refusals in words that say what to do.
var urMailForwardingWords = []struct {
	err   error
	words string
}{
	{sidecar.ErrMailForwardAddressRefused, "mail can't be forwarded to this address: it takes one address outside your network, and not one at your own domain"},
	{sidecar.ErrMailForwardBurnerRefused, "--of takes your own addresses and live categories: ur mail forwarding lists them"},
	{sidecar.ErrMailForwardCodeWrong, "this isn't the code that was sent"},
	{sidecar.ErrMailForwardNoCode, "no code waits, or it is too old or was wrong too often: ur mail forwarding to <address> sends another"},
	{sidecar.ErrMailForwardNone, "nothing is forwarded: ur mail forwarding to <address> starts it"},
	{sidecar.ErrMailForwardNotSent, "the code was not sent: this network can't send mail outside it now. ur mail status says why"},
}

// One request, what stands after it.
func callUrMailForwarding(ctx context.Context, cli *urCli, request *sidecar.MailForwardRequest) (*sidecar.MailForwardStatus, error) {
	result := &sidecar.MailForwardResult{}
	where, err := callUrApproved(ctx, cli, func() (*sidecar.Id, error) {
		*result = sidecar.MailForwardResult{}
		err := cli.callDaemon(ctx, urMethodMailForward, request, true, result)
		return result.ApprovalId, err
	})
	if err != nil {
		for _, known := range urMailForwardingWords {
			if strings.Contains(err.Error(), known.err.Error()) {
				return nil, errors.New(known.words)
			}
		}
		return nil, err
	}
	if where != "" {
		return nil, &urExitError{code: urExitFailed, err: fmt.Errorf("the code wasn't sent: run %s, then this command again", where)}
	}
	if result.Forward == nil {
		return nil, errUrMailForwardingAnswer
	}
	return result.Forward, nil
}

func runUrMailForwarding(ctx context.Context, cli *urCli, options docopt.Opts) error {
	request := &sidecar.MailForwardRequest{Network: urOptionString(options, "--network"), Action: sidecar.MailForwardActionRead}
	sources := urOptionStrings(options, "--of")
	of := sidecar.HarnessSanitizeLine(strings.Join(sources, ", "))
	question := ""
	switch {
	case urOptionBool(options, "to"):
		request.Action, request.Address, request.Sources = sidecar.MailForwardActionSet, urOptionString(options, "<address>"), sources
		question = fmt.Sprintf("Forward the mail of %s to %s? Copies of it leave your network from then on, without the encryption between its devices. %s gets a code first.",
			of, sidecar.HarnessSanitizeLine(request.Address), sidecar.HarnessSanitizeLine(request.Address))
	case urOptionBool(options, "code"):
		request.Action, request.Code = sidecar.MailForwardActionConfirm, strings.TrimSpace(urOptionString(options, "<code>"))
	case urOptionBool(options, "change"):
		request.Action, request.Sources = sidecar.MailForwardActionChange, sources
		question = fmt.Sprintf("Forward the mail of %s from now, and of nothing else?", of)
	case urOptionBool(options, "off"):
		request.Action = sidecar.MailForwardActionEnd
	}
	if question != "" {
		confirmed, err := confirmOnTty(cli, question)
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
	}
	status, err := callUrMailForwarding(ctx, cli, request)
	if err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, status)
	}
	switch request.Action {
	case sidecar.MailForwardActionEnd:
		cli.printf("forwarding is off: your mail stays in your network\n")
		return nil
	case sidecar.MailForwardActionSet:
		if status.Code != nil {
			cli.printf("a code went to %s: ur mail forwarding code <code> takes it until %s\n", sidecar.HarnessSanitizeLine(status.Code.Address), cli.mailClock(ctx, request.Network).message(uint64(status.Code.ExpiresMillis)))
			return nil
		}
	}
	printUrMailForwarding(cli, cli.mailClock(ctx, request.Network), status)
	return nil
}

// What stands, for a person.
func printUrMailForwarding(cli *urCli, clock urMailClock, status *sidecar.MailForwardStatus) {
	if status.Address == "" {
		cli.printf("forwarding: off\n")
	} else {
		cli.printf("forwarding to: %s\n", sidecar.HarnessSanitizeLine(status.Address))
		switch status.Pause {
		case sidecar.MailForwardPausedRefused:
			cli.printf("  paused: its mail server refused the last messages. Your mail stays here. ur mail forwarding to <address> sends a new code\n")
		case sidecar.MailForwardPausedStopped:
			cli.printf("  paused: this address asked to stop. Your mail stays here. ur mail forwarding to <address> sends a new code\n")
		}
		cli.printf("  today: %d of at most %d\n", status.DayCount, status.DayMaxCount)
		if 0 < status.DayLeftCount {
			cli.printf("  not forwarded today, only here: %d\n", status.DayLeftCount)
		}
	}
	if status.Code != nil {
		cli.printf("a code waits for %s until %s\n", sidecar.HarnessSanitizeLine(status.Code.Address), clock.message(uint64(status.Code.ExpiresMillis)))
	}
	for _, source := range status.Sources {
		state := "off"
		if source.On {
			state = "on"
		}
		cli.printf("  %-3s  %s\n", state, sidecar.HarnessSanitizeLine(source.Address))
	}
}
