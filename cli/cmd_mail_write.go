// Writing mail in a terminal (§15.10, §14.5), as a desktop app that uses this daemon writes it:
//
//	ur mail send [--to=<address>]... [--cc=<address>]... [--bcc=<address>]... [--from=<address>] [--subject=<text>]
//	             [--file=<path>] [--attach=<path>]... [--network=<net>]
//	ur mail reply <message> [--from=<address>] [--subject=<text>] [--file=<path>] [--attach=<path>]... [--network=<net>]
//	ur mail forward <message> [--to=<address>]... [--cc=<address>]... [--bcc=<address>]... [--from=<address>]
//	                [--subject=<text>] [--file=<path>] [--attach=<path>]... [--no-files] [--network=<net>]
//
// The text is --file's, else what stdin holds: typed at a terminal, or piped in. ur then asks on /dev/tty, naming who
// gets it, and sends nothing without a yes. Mail to an address outside the network waits for a person on another device
// to approve it. ur waits with it and it goes out once it is approved (mail_on_approval_daemon.go), so nothing has to be
// written twice. Ctrl-C takes it back. Under a harness or without a terminal, mail send submits the
// whole draft on the agent path and reports any pending decision. The shell never answers that decision.
//
// An answer starts as the apps start one: to the message's Reply-To, else to its sender, from the address it arrived at,
// with its text quoted below, and in its conversation. Where the Reply-To isn't the sender's own address, the question
// names both. An answer to a category's mail goes out from that category's current address and no other, since any
// other would tell its sender who the person is.
//
// A message sent on starts as the apps start one too: from the address it arrived at, where that is no category's, with
// its text below what the person writes, which may be nothing. Its files go along, --no-files leaves them.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	// The most of a text that ur reads, past what the network's own limit takes, so a stuck input can't fill memory.
	urMailTextMaxByteCount = 32 * 1024 * 1024
	// The most characters of a message that its answer quotes, as the apps quote.
	urMailQuoteMaxCharCount = 20_000
	// How long one wait for an approval takes, and so how long Ctrl-C may go unseen.
	urMailApprovalWait = time.Second
	// How long taking a message back may take, once the person ended the wait.
	urMailWithdrawTimeout = 5 * time.Second
)

var (
	errUrMailNoRecipient = errors.New("name who gets it with --to, --cc or --bcc")
	errUrMailNoText      = errors.New("the message has no text: nothing was sent")
	errUrMailTextLong    = errors.New("the text is too long to send")
	errUrMailCategory    = errors.New("an answer to a category's mail goes out from the category's address: from any other, it would tell the sender who you are")
	errUrMailNoReplyFrom = errors.New("this message didn't arrive at an address you can answer from: write one with ur mail send")
	errUrMailNoSender    = errors.New("this message names no address to answer")
	// Something in an address would not show, so the question could not name who gets the message.
	errUrMailAddressHidden = errors.New("an address holds characters a terminal can't show, so nothing was sent to it")
)

func runUrMailSend(ctx context.Context, cli *urCli, options docopt.Opts) error {
	draft := &sidecar.DaemonMailDraftParams{
		Network: urOptionString(options, "--network"),
		From:    urOptionString(options, "--from"),
		To:      urOptionStrings(options, "--to"),
		Cc:      urOptionStrings(options, "--cc"),
		Bcc:     urOptionStrings(options, "--bcc"),
		Subject: urOptionString(options, "--subject"),
	}
	if len(draft.To)+len(draft.Cc)+len(draft.Bcc) == 0 {
		return errUrMailNoRecipient
	}
	writing := urMailWritingOf(options)
	writing.fresh = true
	return writeUrMail(ctx, cli, draft, writing)
}

// What stands beside a message's own fields as it is written.
type urMailWriting struct {
	// The shell can only submit a new draft, never one of the person's threads.
	fresh bool
	// the text's file, "" for stdin
	path string
	// the files to attach
	attach []string
	// the files of the message sent on that go along
	from []*urMailAttachment
	// what goes below the person's text, "" for nothing
	quote string
	// a sentence the question starts with, "" for none
	notice string
	// the message may go out with no text of the person's own
	mayBeEmpty bool
}

// The parts of a message that every command that writes one takes the same way.
func urMailWritingOf(options docopt.Opts) *urMailWriting {
	attach := urOptionStrings(options, "--attach")
	return &urMailWriting{path: urOptionString(options, "--file"), attach: attach, mayBeEmpty: 0 < len(attach)}
}

func runUrMailReply(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	message, err := readUrMail(ctx, cli, network, urMailMessageId(options))
	if err != nil {
		return err
	}
	draft, err := urMailReplyOf(message)
	if err != nil {
		return err
	}
	draft.Network = network
	if from := urOptionString(options, "--from"); from != "" && !strings.EqualFold(from, draft.From) {
		if draft.Category {
			return errUrMailCategory
		}
		draft.From = from
	}
	if subject := urOptionString(options, "--subject"); subject != "" {
		draft.Subject = subject
	}
	writing := urMailWritingOf(options)
	writing.quote, writing.notice = urMailQuoteOf(message), urMailReplyNotice(message, draft.To)
	return writeUrMail(ctx, cli, draft, writing)
}

func runUrMailForward(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	draft := &sidecar.DaemonMailDraftParams{
		Network: network,
		From:    urOptionString(options, "--from"),
		To:      urOptionStrings(options, "--to"),
		Cc:      urOptionStrings(options, "--cc"),
		Bcc:     urOptionStrings(options, "--bcc"),
		Subject: urOptionString(options, "--subject"),
	}
	if len(draft.To)+len(draft.Cc)+len(draft.Bcc) == 0 {
		return errUrMailNoRecipient
	}
	message, err := readUrMail(ctx, cli, network, urMailMessageId(options))
	if err != nil {
		return err
	}
	if draft.From == "" && !urMailOfCategory(message) {
		draft.From = message.ReplyFrom
	}
	if draft.Subject == "" {
		draft.Subject = urMailMarkedSubject("Fwd:", message.Subject)
	}
	writing := urMailWritingOf(options)
	if withoutFiles, _ := options.Bool("--no-files"); 0 < message.AttachmentCount && !withoutFiles {
		if writing.from, err = urMailMessageAttachmentsOf(ctx, cli, network, message.Id); err != nil {
			return err
		}
	}
	writing.quote, writing.mayBeEmpty = urMailForwardOf(message), true
	return writeUrMail(ctx, cli, draft, writing)
}

// subject with mark before it, which every mail app reads and none translates. One that has it keeps it alone.
func urMailMarkedSubject(mark string, subject string) string {
	subject = strings.TrimSpace(sidecar.HarnessSanitizeLine(subject))
	if len(subject) < len(mark) || !strings.EqualFold(subject[:len(mark)], mark) {
		subject = strings.TrimSpace(mark + " " + subject)
	}
	return subject
}

// The values of a message's header field.
func urMailHeader(message *sidecar.MailInboxRead, name string) []string {
	values := []string{}
	for _, header := range message.Headers {
		if strings.EqualFold(header.Name, name) {
			values = append(values, header.Value)
		}
	}
	return values
}

// Whom an answer to message goes to, from where, and its subject.
func urMailReplyOf(message *sidecar.MailInboxRead) (*sidecar.DaemonMailDraftParams, error) {
	if message.ReplyFrom == "" {
		return nil, errUrMailNoReplyFrom
	}
	fields := [][]string{urMailHeader(message, "Reply-To"), urMailHeader(message, "From"), {message.From}}
	if slices.Contains(message.Labels, sidecar.MailLabelSent) {
		// an answer to what the person sent goes to whom they sent it
		fields = [][]string{urMailHeader(message, "To")}
	}
	to := urMailFirstAddresses(fields...)
	if len(to) == 0 {
		return nil, errUrMailNoSender
	}
	draft := &sidecar.DaemonMailDraftParams{From: message.ReplyFrom, Category: urMailOfCategory(message), To: to, Subject: urMailMarkedSubject("Re:", message.Subject)}
	settings := sidecar.DefaultMailSendSettings()
	draft.InReplyTo, draft.References = urMailThreadOf(message, settings)
	if subject := sidecar.HarnessSanitizeLine(message.Subject); draft.InReplyTo != "" && len(subject) <= settings.SubjectMaxByteCount {
		// for whoever approves the answer
		draft.ReplySubject = subject
	}
	return draft, nil
}

// Whether message came to a category's address, which a person's other addresses are never told of.
func urMailOfCategory(message *sidecar.MailInboxRead) bool {
	return message.BurnerLabel != "" || message.CategoryLabel != ""
}

// The message ids of a header field's value (RFC 5322 section 3.6.4) that a send may name, in order.
func urMailMessageIds(settings *sidecar.MailSendSettings, values []string) []string {
	ids := []string{}
	for _, value := range values {
		for _, part := range strings.Split(value, "<")[1:] {
			id, _, closed := strings.Cut(part, ">")
			id = strings.TrimSpace(id)
			if closed && len(id) <= settings.MessageIdMaxByteCount && strings.Contains(id, "@") &&
				!strings.ContainsFunc(id, func(r rune) bool { return r <= ' ' || '~' < r }) && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// The conversation that an answer to message joins: the message's own id, and those before it, oldest first. Of a long
// one the first stays, by which a conversation is found, and the last. A message without an id has none.
func urMailThreadOf(message *sidecar.MailInboxRead, settings *sidecar.MailSendSettings) (inReplyTo string, references []string) {
	own := urMailMessageIds(settings, urMailHeader(message, "Message-ID"))
	if len(own) == 0 {
		return "", nil
	}
	before := urMailMessageIds(settings, urMailHeader(message, "References"))
	if len(before) == 0 {
		before = urMailMessageIds(settings, urMailHeader(message, "In-Reply-To"))
	}
	before = slices.DeleteFunc(before, func(id string) bool { return id == own[0] })
	if over := len(before) - settings.ReferenceMaxCount; 0 < over {
		before = slices.Delete(before, 1, 1+over)
	}
	return own[0], before
}

// The addresses of the first of fields that holds any, each once. A value that doesn't read counts as none.
func urMailFirstAddresses(fields ...[]string) []string {
	found := []string{}
	for _, values := range fields {
		for _, value := range values {
			addresses, err := mail.ParseAddressList(value)
			if err != nil {
				continue
			}
			for _, address := range addresses {
				if !slices.Contains(found, address.Address) {
					found = append(found, address.Address)
				}
			}
		}
		if len(found) != 0 {
			break
		}
	}
	return found
}

// What the question of an answer to message says first where the answer goes to an address that isn't its sender's: a
// Reply-To may lead to anyone. "" where every address of to is the sender's, or the person sent the message.
func urMailReplyNotice(message *sidecar.MailInboxRead, to []string) string {
	if slices.Contains(message.Labels, sidecar.MailLabelSent) {
		return ""
	}
	senders := urMailFirstAddresses(urMailHeader(message, "From"), []string{message.From})
	others := slices.DeleteFunc(slices.Clone(to), func(address string) bool {
		return slices.ContainsFunc(senders, func(sender string) bool { return strings.EqualFold(sender, address) })
	})
	if len(others) == 0 {
		return ""
	}
	sender := sidecar.HarnessSanitizeLine(strings.Join(senders, ", "))
	if sender == "" {
		return fmt.Sprintf("The sender's address can't be read, and answers go to %s.", strings.Join(to, ", "))
	}
	return fmt.Sprintf("The sender is %s, but asks for answers at %s.", sender, strings.Join(to, ", "))
}

// As much of message's text as goes into another, with a mark where it goes on.
func urMailQuotedText(message *sidecar.MailInboxRead) string {
	text := strings.TrimSpace(urMailText(message.Text))
	if urMailQuoteMaxCharCount < utf8.RuneCountInString(text) {
		text = strings.TrimSpace(string([]rune(text)[:urMailQuoteMaxCharCount])) + "\n…"
	}
	return text
}

// message as it is sent on, below what the person writes: who sent it, to whom and when, then its text.
func urMailForwardOf(message *sidecar.MailInboxRead) string {
	lines := []string{"---------- Forwarded message ----------"}
	for _, name := range []string{"From", "Date", "Subject", "To", "Cc"} {
		if values := urMailHeader(message, name); 0 < len(values) {
			lines = append(lines, sidecar.HarnessSanitizeLine(name+": "+values[0]))
		}
	}
	return strings.Join(lines, "\n") + "\n\n" + urMailQuotedText(message)
}

// message as its answer quotes it, below what the person writes.
func urMailQuoteOf(message *sidecar.MailInboxRead) string {
	lines := strings.Split(urMailQuotedText(message), "\n")
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, ">"):
			lines[i] = ">" + line
		case strings.TrimSpace(line) == "":
			lines[i] = ">"
		default:
			lines[i] = "> " + line
		}
	}
	return sidecar.HarnessSanitizeLine("On "+urMailQuotedTime(message.TimeMillis)+", "+message.From+" wrote:") + "\n" + strings.Join(lines, "\n")
}

// The text the person writes: path's, "-" naming stdin, else stdin's.
func readUrMailText(cli *urCli, path string) (string, error) {
	if path == "" && cli.stdinIsTerminal() {
		fmt.Fprintf(cli.stderr, "Write the message. End it with Ctrl-D on a line of its own, or with Ctrl-Z and Enter on Windows.\n")
	}
	return readUrTextInput(cli, path, urMailTextMaxByteCount, errUrMailTextLong)
}

// The address to write from where the person names none: the only one they have.
func urMailOwnAddress(ctx context.Context, cli *urCli, network string) (string, error) {
	people := &urMailPeopleReply{}
	if err := cli.callDaemon(ctx, urMethodMailPeople, &urMailAppParams{Network: network}, false, people); err != nil {
		return "", err
	}
	addresses := []string{}
	for _, person := range people.People {
		if person.Me {
			addresses = append(addresses, person.Addresses...)
		}
	}
	switch len(addresses) {
	case 0:
		return "", errors.New("you have no address to write from yet: make one with ur mail address add")
	case 1:
		return addresses[0], nil
	}
	return "", errors.New("say which address to write from with --from: " + sidecar.HarnessSanitizeLine(strings.Join(addresses, ", ")))
}

// Takes the text, asks the person and sends draft as writing says.
func writeUrMail(ctx context.Context, cli *urCli, draft *sidecar.DaemonMailDraftParams, writing *urMailWriting) error {
	for _, address := range slices.Concat([]string{draft.From}, draft.To, draft.Cc, draft.Bcc) {
		if sidecar.HarnessSanitizeLine(address) != address {
			return errUrMailAddressHidden
		}
	}
	files, err := urMailAttachmentsOf(writing.attach)
	if err != nil {
		return err
	}
	if files = append(files, writing.from...); checkUrMailAttachments(files) != nil {
		return checkUrMailAttachments(files)
	}
	if draft.From == "" {
		from, err := urMailOwnAddress(ctx, cli, draft.Network)
		if err != nil {
			return err
		}
		draft.From = from
	}
	if err := checkUrMailInternet(ctx, cli, draft); err != nil {
		return err
	}
	text, err := readUrMailText(cli, writing.path)
	if err != nil {
		return err
	}
	if strings.TrimSpace(text) == "" {
		if !writing.mayBeEmpty {
			return errUrMailNoText
		}
		text = ""
	}
	if writing.quote != "" {
		if text != "" {
			text = strings.TrimRight(text, "\n") + "\n\n"
		}
		text += writing.quote + "\n"
	}
	draft.Text = text
	if writing.fresh {
		under, _ := urUpdateDaemonSays(ctx, cli, defaultUrUpdateSettings())
		if under || sidecar.AgentMarkOf(cli.getenv) != "" {
			return sendUrAgentMail(ctx, cli, draft, files)
		}
	}
	question := fmt.Sprintf("send this to %s from %s", strings.Join(draft.To, ", "), draft.From)
	if len(draft.To) == 0 {
		question = "send this from " + draft.From
	}
	if 0 < len(draft.Cc) {
		question += ", with a copy to " + strings.Join(draft.Cc, ", ")
	}
	if 0 < len(draft.Bcc) {
		question += ", with a hidden copy to " + strings.Join(draft.Bcc, ", ")
	}
	question += urMailAttachmentWords(files)
	if writing.notice != "" {
		question = writing.notice + "\n" + question
	}
	confirmed, err := confirmOnTty(cli, question+"?")
	if writing.fresh && errors.Is(err, errUrNoTty) {
		return sendUrAgentMail(ctx, cli, draft, files)
	}
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing sent\n")
		return nil
	}
	scope, err := urOwnScope(ctx, cli, draft.Network)
	if err != nil {
		return err
	}
	dropFiles, err := attachUrMailFiles(ctx, cli, draft, files)
	defer dropFiles()
	if err != nil {
		return err
	}
	return sendUrMail(ctx, cli, scope, draft)
}

// Says before the person writes that this ur can't send mail to the internet, or from when the network can: an error
// where the message goes nowhere else, and a line for each recipient who won't get it otherwise. What can't be read here
// is no reason to stop: the send itself says it.
func checkUrMailInternet(ctx context.Context, cli *urCli, draft *sidecar.DaemonMailDraftParams) error {
	status := &urMailStatusReply{}
	if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{Network: draft.Network}, false, status); err != nil {
		return ctx.Err()
	}
	words := status.outsideWords(cli.mailClock(ctx, draft.Network))
	if words == "" {
		return nil
	}
	check := &sidecar.DaemonMailSendCheckReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailCheckSend, draft, false, check); err != nil {
		return ctx.Err()
	}
	recipients, outside := slices.Concat(draft.To, draft.Cc, draft.Bcc), []string{}
	for _, address := range recipients {
		_, domain, _ := strings.Cut(address, "@")
		if slices.ContainsFunc(check.Domains, func(each *sidecar.DaemonMailDomainCheck) bool { return strings.EqualFold(each.Domain, domain) }) {
			outside = append(outside, address)
		}
	}
	if len(outside) == len(recipients) {
		return fmt.Errorf("nothing was sent: %s", words)
	}
	for _, address := range outside {
		fmt.Fprintf(cli.stderr, "%s won't get it: %s\n", address, words)
	}
	return nil
}

// Sends draft and, where it needs an approval, waits for that on the one session the daemon holds it for.
func sendUrMail(ctx context.Context, cli *urCli, scope *sidecar.MemberReviewScope, draft *sidecar.DaemonMailDraftParams) error {
	client, err := cli.connectDaemon(ctx, cli.hello(sidecar.DaemonModeControl), nil)
	if err != nil {
		return err
	}
	defer client.Close()
	call := func(ctx context.Context, method string, params any, confirmed bool, reply any) error {
		callCtx, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
		defer cancel()
		return client.Call(callCtx, method, params, confirmed, reply)
	}
	reply := &sidecar.DaemonMailOnApprovalReply{}
	err = call(ctx, sidecar.DaemonMethodMailOnApprovalSend, &sidecar.DaemonMailOnApprovalSendParams{
		DaemonMailOnApprovalParams: sidecar.DaemonMailOnApprovalParams{MemberReviewScope: *scope, WhenApproved: true},
		From:                       draft.From, Category: draft.Category, To: draft.To, Cc: draft.Cc, Bcc: draft.Bcc, Subject: draft.Subject, Text: draft.Text,
		InReplyTo: draft.InReplyTo, References: draft.References, ReplySubject: draft.ReplySubject, DraftId: draft.DraftId, Files: draft.Files,
	}, true, reply)
	if err != nil {
		return urMailSendError(err)
	}
	// takes the message back on the session that holds it
	takeBack := func(action *sidecar.DaemonMailOnApprovalActionParams) error {
		withdrawCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), urMailWithdrawTimeout)
		defer cancel()
		withdrawn := &sidecar.DaemonMailOnApprovalWithdrawReply{}
		params := &sidecar.DaemonMailOnApprovalActionParams{Network: action.Network, Action: action.Action}
		if err := call(withdrawCtx, sidecar.DaemonMethodMailOnApprovalWithdraw, params, false, withdrawn); err == nil && withdrawn.Withdrawn {
			cli.printf("taken back: nothing was sent\n")
			return nil
		}
		return errors.New("it could not be taken back for certain: look in Sent before you send it again")
	}
	if !reply.Done && reply.Action != nil && reply.ApprovalId != nil {
		where, err := urApproveInPlace(ctx, cli, *reply.ApprovalId, nil)
		if err != nil {
			back := takeBack(&sidecar.DaemonMailOnApprovalActionParams{Network: scope.Network, Action: *reply.Action})
			if back != nil || ctx.Err() != nil {
				return back
			}
			return err
		}
		if where != "" {
			cli.printf("waiting for approval: run %s, and it goes out. Ctrl-C takes it back.\n", where)
		}
	}
	for !reply.Done {
		if reply.Action == nil {
			return errors.New("the daemon answered no send to wait for: look in Sent before you send it again")
		}
		action := &sidecar.DaemonMailOnApprovalActionParams{Network: scope.Network, Action: *reply.Action, WaitMs: urMailApprovalWait.Milliseconds()}
		next := &sidecar.DaemonMailOnApprovalReply{}
		// a call that is cut short ends its session, and nothing could be taken back on it: Ctrl-C counts between two waits
		err := call(context.WithoutCancel(ctx), sidecar.DaemonMethodMailOnApprovalWait, action, false, next)
		if err != nil && ctx.Err() == nil {
			return urMailSendError(err)
		}
		if ctx.Err() != nil && (err != nil || !next.Done) {
			return takeBack(action)
		}
		reply = next
	}
	err = printUrMailSent(ctx, cli, draft.Network, reply)
	outside := func(recipient *sidecar.DaemonMailOnApprovalRecipient) bool {
		switch sidecar.MailSendOutcome(recipient.Outcome) {
		case sidecar.MailSendInternetRefused, sidecar.MailSendInternetWaits, sidecar.MailSendQueued:
			return true
		}
		return false
	}
	if reply.Send != nil && slices.ContainsFunc(reply.Send.Recipients, outside) {
		status := &urMailStatusReply{}
		if call(ctx, urMethodMailStatus, &urNetworkParams{Network: draft.Network}, false, status) == nil {
			if words := status.outsideWords(cli.mailClock(ctx, draft.Network)); words != "" {
				fmt.Fprintf(cli.stderr, "%s\n", words)
			} else if words := status.waitingWords(); words != "" {
				fmt.Fprintf(cli.stderr, "%s\n", words)
			}
		}
	}
	return err
}

// A failed send's error. What the daemon itself refused was not sent; a call that broke off tells nothing.
func urMailSendError(err error) error {
	var refusal *sidecar.DaemonRpcError
	if errors.As(err, &refusal) {
		return err
	}
	return fmt.Errorf("whether it was sent is not known, so look in Sent before you send it again: %w", err)
}

// A message to the internet that no computer has sent yet: it may wait long, so nobody should take it as sent.
const urMailQueuedWords = "not sent yet: ur mail waiting lists it, and ur mail cancel takes it back"

// What became of a message for one recipient, in words (sidecar.MailSendOutcome).
var urMailOutcomeWords = map[string]string{
	string(sidecar.MailSendDelivered):       "delivered",
	string(sidecar.MailSendQueued):          urMailQueuedWords,
	string(sidecar.MailSendUnknown):         "not sent: nobody has this address",
	string(sidecar.MailSendNoDepositRight):  "not sent: this device may not deliver to it",
	string(sidecar.MailSendInternetRefused): "not sent: this network can't send mail to the internet yet",
	string(sidecar.MailSendInternetWaits):   "not sent: this device can't send mail to the internet",
	string(sidecar.MailSendFailed):          "not sent: try again",
}

// Prints how a send ended, a line for each recipient, and fails where one of them got nothing.
func printUrMailSent(ctx context.Context, cli *urCli, network string, reply *sidecar.DaemonMailOnApprovalReply) error {
	if reply.Send == nil {
		if reply.ApprovalId != nil {
			cli.printf("approval pending: run %s, then send it again. ur keeps no copy of the text.\n", urApproveWhere(ctx, cli, *reply.ApprovalId))
			return &urExitError{code: urExitFailed, err: errors.New("the message waits for approval")}
		}
		return errors.New("the daemon answered no send: look in Sent before you send it again")
	}
	failed := 0
	for _, recipient := range reply.Send.Recipients {
		words := urMailOutcomeWords[recipient.Outcome]
		if words == "" {
			words = recipient.Outcome
		}
		if recipient.Outcome != string(sidecar.MailSendDelivered) && recipient.Outcome != string(sidecar.MailSendQueued) {
			failed += 1
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(recipient.Address+": "+words))
	}
	switch {
	case 0 < reply.Send.SentBeforeMillis:
		cli.printf("not sent again: this same message was already sent on %s\n", cli.mailClock(ctx, network).text(reply.Send.SentBeforeMillis))
	case len(reply.Send.Recipients) == 0:
		cli.printf("sent\n")
	}
	if 0 < failed {
		return &urExitError{code: urExitFailed, err: fmt.Errorf("%d of %d recipients got nothing", failed, len(reply.Send.Recipients))}
	}
	return nil
}

// Submit all parts and the final draft on one connection. The daemon
// derives the run from the caller. The shell has no confirmation to give.
func sendUrAgentMail(ctx context.Context, cli *urCli, draft *sidecar.DaemonMailDraftParams, files []*urMailAttachment) error {
	client, err := cli.connectDaemon(ctx, cli.hello(sidecar.DaemonModeControl), nil)
	if err != nil {
		return err
	}
	defer client.Close()
	call := func(params *sidecar.DaemonMailAgentSendParams, reply *sidecar.DaemonMailSendReply) error {
		callCtx, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
		defer cancel()
		return client.Call(callCtx, sidecar.DaemonMethodMailAgentSend, params, false, reply)
	}
	for i, file := range files {
		if file.ofMessage != nil {
			return sidecar.ErrMailSendPersonOnly
		}
		err := file.parts(ctx, cli, func(offset int64, data []byte, last bool) error {
			return call(&sidecar.DaemonMailAgentSendParams{
				DaemonMailDraftParams: sidecar.DaemonMailDraftParams{Network: draft.Network},
				Part:                  &sidecar.DaemonMailAgentPart{Name: file.name, Index: i, Offset: offset, Data: data, Last: last},
			}, &sidecar.DaemonMailSendReply{})
		})
		if err != nil {
			return err
		}
	}
	reply := &sidecar.DaemonMailSendReply{}
	if err := call(&sidecar.DaemonMailAgentSendParams{DaemonMailDraftParams: *draft, FileCount: len(files)}, reply); err != nil {
		return urMailSendError(err)
	}
	if reply.ApprovalId != nil {
		cli.printf("Nothing sent. The draft is waiting for approval. After approval, submit the same message again.\n")
		return &urExitError{code: urExitFailed, err: errors.New("the message waits for approval")}
	}
	if reply.SendId == nil {
		return sidecar.ErrMailSendUncertain
	}
	sent := &sidecar.DaemonMailOnApprovalSendMade{SendId: *reply.SendId, SentBeforeMillis: reply.SentBeforeMillis}
	for _, to := range reply.Recipients {
		sent.Recipients = append(sent.Recipients, &sidecar.DaemonMailOnApprovalRecipient{Address: to.Address, Outcome: to.Outcome, Limit: to.Limit})
	}
	return printUrMailSent(ctx, cli, draft.Network, &sidecar.DaemonMailOnApprovalReply{Done: true, Send: sent})
}
