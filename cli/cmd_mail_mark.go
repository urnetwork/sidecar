// What a person does with messages they have, in a terminal (§15.7, §15.9), as an app's message screen does it:
//
//	ur mail mark <message>... (--read | --unread | --flag | --unflag | --archive | --inbox | --spam | --not-spam)
//	             [--network=<net>]
//	    one change of each message named. The opposite takes it back, so nothing is asked
//	ur mail codes [--json] [--network=<net>]
//	    the sign-in codes that came by mail in the last hour, the newest first. A login's own code is ur burner
//	    password --code's, which takes the computer's unlock
//	ur mail unsubscribe <message> [--network=<net>]
//	    asks the list that sent a message to stop, asked on /dev/tty first. Its other mail still comes: ur mail block
//	    refuses that

package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// How far back ur mail codes looks: a site's code rarely lasts longer.
const urMailCodesAge = time.Hour

// The changes of ur mail mark, each by its option.
var urMailMarks = []struct {
	option string
	flags  sidecar.MailInboxFlags
	words  string
}{
	{option: "--read", flags: sidecar.MailInboxFlags{Seen: new(true)}, words: "read"},
	{option: "--unread", flags: sidecar.MailInboxFlags{Seen: new(false)}, words: "unread"},
	{option: "--flag", flags: sidecar.MailInboxFlags{Flagged: new(true)}, words: "flagged"},
	{option: "--unflag", flags: sidecar.MailInboxFlags{Flagged: new(false)}, words: "no longer flagged"},
	{option: "--archive", flags: sidecar.MailInboxFlags{Archive: new(true)}, words: "in Archive"},
	{option: "--inbox", flags: sidecar.MailInboxFlags{Archive: new(false)}, words: "in the inbox"},
	{option: "--spam", flags: sidecar.MailInboxFlags{Verdict: "spam"}, words: "spam"},
	{option: "--not-spam", flags: sidecar.MailInboxFlags{Verdict: "not_spam"}, words: "not spam"},
}

func runUrMailMark(ctx context.Context, cli *urCli, options docopt.Opts) error {
	ids := urOptionStrings(options, "<message>")
	for _, mark := range urMailMarks {
		if !urOptionBool(options, mark.option) {
			continue
		}
		if err := changeUrMail(ctx, cli, urOptionString(options, "--network"), ids, mark.flags); err != nil {
			return err
		}
		cli.printf("%s: %d\n", mark.words, len(ids))
		return nil
	}
	return errors.New("say what the messages are marked as")
}

func runUrMailCodes(ctx context.Context, cli *urCli, options docopt.Opts) error {
	reply := &urMailCodesReply{}
	params := &urMailAppParams{Network: urOptionString(options, "--network"), SinceMs: time.Now().Add(-urMailCodesAge).UnixMilli()}
	if err := cli.callDaemon(ctx, urMethodMailCodes, params, true, reply); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, reply)
	}
	if len(reply.Codes) == 0 {
		cli.printf("no codes came by mail in the last hour\n")
	}
	for _, code := range reply.Codes {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%s  %s  %s", code.Code, urMailTime(uint64(max(code.TimeMs, 0))), code.Address)))
	}
	return nil
}

// What became of an unsubscribe that the list was asked for, by its state (sidecar.MailUnsubscribeResult.State).
var urMailUnsubscribeWords = map[string]string{
	sidecar.MailUnsubscribeStateSent:   "unsubscribed",
	sidecar.MailUnsubscribeStateQueued: "the list didn't answer yet: ur asks it again by itself",
}

// Why no request went to a list, by the core's own refusal.
var urMailUnsubscribeRefusals = map[error]string{
	sidecar.ErrMailUnsubscribeScope:     "this message is spam, too old, or not in your inbox, so its list is asked nothing",
	sidecar.ErrMailUnsubscribeHeader:    "this message offers no safe way to unsubscribe: ur mail block refuses its sender's mail",
	sidecar.ErrMailUnsubscribeTarget:    "this message offers no safe way to unsubscribe: ur mail block refuses its sender's mail",
	sidecar.ErrMailUnsubscribeSignature: "nothing proves that this message is from its list, so the list is asked nothing: ur mail block refuses its sender's mail",
	sidecar.ErrMailUnsubscribeEgress:    "this computer can't reach the list now, so you're still subscribed",
	sidecar.ErrMailUnsubscribeUncertain: "the list didn't answer, so you may still be subscribed",
}

// err as the person reads it, where it is one of the core's refusals.
func urMailUnsubscribeError(err error) error {
	rpcErr := (*sidecar.DaemonRpcError)(nil)
	if errors.As(err, &rpcErr) {
		for refusal, words := range urMailUnsubscribeRefusals {
			if rpcErr.Message == refusal.Error() {
				return errors.New(words)
			}
		}
	}
	return err
}

// Asks for the unsubscribe, and once more after the person approved it here. where says how to approve it where it still
// waits, "" where the list was asked.
func callUrMailUnsubscribe(ctx context.Context, cli *urCli, params *urMailUnsubscribeParams) (reply *urMailUnsubscribeReply, where string, err error) {
	reply = &urMailUnsubscribeReply{}
	if err := cli.callDaemon(ctx, urMethodMailUnsubscribe, params, true, reply); err != nil || reply.ApprovalId == nil {
		return reply, "", err
	}
	approvalId := *reply.ApprovalId
	if where, err = urApproveInPlace(ctx, cli, approvalId); err != nil || where != "" {
		return reply, where, err
	}
	// the approval reaches what the daemon reads a moment after it was given
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.ApprovalSeenWait)
	defer cancel()
	for {
		reply = &urMailUnsubscribeReply{}
		if err := cli.callDaemon(ctx, urMethodMailUnsubscribe, params, true, reply); err != nil || reply.ApprovalId == nil {
			return reply, "", err
		}
		if *reply.ApprovalId != approvalId {
			return reply, urApproveWhere(ctx, cli, *reply.ApprovalId), nil
		}
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return reply, "", ctx.Err()
			}
			return reply, "", errUrApprovalUnseen
		case <-time.After(cli.settings.ApprovalSeenInterval):
		}
	}
}

func runUrMailUnsubscribe(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	message, err := readUrMail(ctx, cli, network, urMailMessageId(options))
	if err != nil {
		return err
	}
	if !message.ListMail {
		return errors.New("this message is no list's: ur mail block refuses its sender's mail")
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Unsubscribe from %s? This asks the list to stop its mail to the address the message came to. The list learns nothing else, not even your IP address.",
		sidecar.HarnessSanitizeLine(message.From)))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply, where, err := callUrMailUnsubscribe(ctx, cli, &urMailUnsubscribeParams{Network: network, Id: message.Id})
	if err != nil {
		return urMailUnsubscribeError(err)
	}
	if where != "" {
		return &urExitError{code: urExitFailed, err: fmt.Errorf("the list wasn't asked yet: run %s, then this command again", where)}
	}
	words, ok := urMailUnsubscribeWords[reply.State]
	if !ok {
		return &urExitError{code: urExitFailed, err: errors.New("the list refused to unsubscribe you: ur mail block refuses its mail")}
	}
	cli.printf("%s\n", words)
	return nil
}
