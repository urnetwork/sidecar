// Reading mail in a terminal (§15.7, §15.9), over the daemon methods the apps read it by (daemon_mail.go):
//
//	ur mail ls [<place>] [--folder=<folder>] [--limit=<n>] [--cursor=<cursor>] [--json] [--network=<net>]
//	    a folder's messages, newest first. <place> is one address, or a category by its label
//	ur mail unread [--json] [--network=<net>]
//	    the unread messages of each address and category
//	ur mail read <message> [--json] [--network=<net>]
//	    one message by the id ls names. Reading one at a terminal marks it read, as opening it in an app does
//
// Everything a message says is its sender's. A field goes out through HarnessSanitizeLine, the text through
// HarnessSanitize and JSON through HarnessJsonTerminalSafe, so none of it moves the cursor, sets a colour or puts one
// address under another's text. What ur itself says of a message stands above the empty line and the message's own
// words below it, so a message can't add to what ur says.

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The usage of the commands that read, write and change messages, which cmd_mail.go's holds.
const urMailMessagesUsage = "  ur mail ls [<place>] [--folder=<folder>] [--limit=<n>] [--cursor=<cursor>] [--json] [--network=<net>]\n" +
	"  ur mail unread [--json] [--network=<net>]\n" +
	"  ur mail read <message> [--json] [--network=<net>]\n" +
	"  ur mail save <message> [<file>]... [--into=<folder>] [--network=<net>]\n" +
	"  ur mail search <query> [--older] [--limit=<n>] [--json] [--network=<net>]\n" +
	"  ur mail send [--to=<address>]... [--cc=<address>]... [--bcc=<address>]... [--from=<address>] [--subject=<text>] [--file=<path>] [--attach=<path>]... [--network=<net>]\n" +
	"  ur mail reply <message> [--from=<address>] [--subject=<text>] [--file=<path>] [--attach=<path>]... [--network=<net>]\n" +
	"  ur mail forward <message> [--to=<address>]... [--cc=<address>]... [--bcc=<address>]... [--from=<address>] [--subject=<text>] [--file=<path>] [--attach=<path>]... [--no-files] [--network=<net>]\n" +
	"  ur mail forwarding [--json] [--network=<net>]\n" +
	"  ur mail forwarding to <address> --of=<source>... [--network=<net>]\n" +
	"  ur mail forwarding code <code> [--network=<net>]\n" +
	"  ur mail forwarding change --of=<source>... [--network=<net>]\n" +
	"  ur mail forwarding off [--network=<net>]\n" +
	"  ur mail mark <message>... (--read | --unread | --flag | --unflag | --archive | --inbox | --spam | --not-spam) [--network=<net>]\n" +
	"  ur mail codes [--json] [--network=<net>]\n" +
	"  ur mail unsubscribe <message> [--network=<net>]\n" +
	"  ur mail delete <message>... [--undo] [--network=<net>]\n" +
	"  ur mail block <message> [--unsubscribe] [--network=<net>]\n" +
	"  ur mail blocked [--json] [--network=<net>]\n" +
	"  ur mail cleanup [--spam] [--network=<net>]\n" +
	"  ur mail unblock <sender> [--network=<net>]\n" +
	"  ur mail rule [--json] [--network=<net>]\n" +
	"  ur mail rule on [--keep=<sender>]... [--network=<net>]\n" +
	"  ur mail rule off [--network=<net>]\n" +
	"  ur mail spam [--json] [--network=<net>]\n" +
	"  ur mail spam model <model> [--network=<net>]\n" +
	"  ur mail spam report (on | off) [--provider] [--network=<net>]\n" +
	"  ur mail keep <sender> [--undo] [--network=<net>]"

// The header fields shown above a message, in this order.
var urMailHeaderNames = []string{"From", "Sender", "Reply-To", "To", "Cc", "Date", "Subject"}

var errUrMailLimit = errors.New("--limit takes a positive count")

// Runs a command of urMailMessagesUsage, false for any other.
func runUrMailMessages(ctx context.Context, cli *urCli, options docopt.Opts) (bool, error) {
	for _, command := range []struct {
		name string
		run  func(ctx context.Context, cli *urCli, options docopt.Opts) error
	}{
		{name: "ls", run: runUrMailList},
		{name: "unread", run: runUrMailUnread},
		{name: "read", run: runUrMailRead},
		{name: "save", run: runUrMailSave},
		{name: "search", run: runUrMailSearch},
		{name: "send", run: runUrMailSend},
		{name: "reply", run: runUrMailReply},
		{name: "forward", run: runUrMailForward},
		{name: "forwarding", run: runUrMailForwarding},
		{name: "mark", run: runUrMailMark},
		{name: "codes", run: runUrMailCodes},
		{name: "unsubscribe", run: runUrMailUnsubscribe},
		{name: "delete", run: runUrMailDelete},
		{name: "block", run: runUrMailBlock},
		{name: "blocked", run: runUrMailBlocked},
		{name: "cleanup", run: runUrMailCleanup},
		{name: "unblock", run: runUrMailUnblock},
		{name: "rule", run: runUrMailRule},
		{name: "spam", run: runUrMailSpam},
		{name: "keep", run: runUrMailKeep},
	} {
		if options[command.name] == true {
			return true, command.run(ctx, cli, options)
		}
	}
	return false, nil
}

// --limit, 0 where it is not given.
func urMailLimit(options docopt.Opts) (int, error) {
	text := urOptionString(options, "--limit")
	if text == "" {
		return 0, nil
	}
	limit, err := strconv.Atoi(text)
	if err != nil || limit <= 0 {
		return 0, errUrMailLimit
	}
	return limit, nil
}

// value as one line of JSON that no terminal acts on.
func printUrMailJson(cli *urCli, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = cli.stdout.Write(append(sidecar.HarnessJsonTerminalSafe(data), '\n'))
	return err
}

// The time in a list, which agents read too, as every tool writes it.
func urMailListTime(millis uint64) string {
	return sidecar.ToolMillisText(urMailMillisOf(millis))
}

// Milliseconds since the epoch in the person's own time, "" for none.
func urMailTime(millis uint64) string {
	if millis == 0 {
		return ""
	}
	return time.UnixMilli(urMailMillisOf(millis)).Local().Format("2006-01-02 15:04")
}

// A message's line in a list: its id, when it came, whether it is unread, who sent it, its subject and where it came in.
func urMailLine(id string, at string, state string, from string, subject string, address string) string {
	if strings.TrimSpace(subject) == "" {
		subject = "(no subject)"
	}
	line := fmt.Sprintf("%s  %s  %-6s  %s  %s", id, at, state, from, subject)
	if address != "" {
		line += "  [" + address + "]"
	}
	return sidecar.HarnessSanitizeLine(line)
}

func runUrMailList(ctx context.Context, cli *urCli, options docopt.Opts) error {
	limit, err := urMailLimit(options)
	if err != nil {
		return err
	}
	params := &urMailListParams{
		Network: urOptionString(options, "--network"),
		Folder:  urOptionString(options, "--folder"),
		Cursor:  urOptionString(options, "--cursor"),
		Limit:   limit,
	}
	if place := urOptionString(options, "<place>"); strings.Contains(place, "@") {
		params.Addresses = []string{place}
	} else if place != "" {
		params.BurnerLabels = []string{place}
	}
	page := &sidecar.MailInboxPage{}
	if err := cli.callDaemon(ctx, urMethodMailList, params, false, page); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, page)
	}
	if len(page.Messages)+len(page.Waiting) == 0 {
		cli.printf("no messages\n")
	}
	for _, message := range page.Waiting {
		cli.printf("%s\n", urMailLine(message.Id, urMailListTime(message.TimeMillis), "waits", message.From, message.Subject, message.Address))
	}
	if 0 < len(page.Waiting) || page.WaitingMore {
		more := ""
		if page.WaitingMore {
			more = "; more wait than are shown"
		}
		fmt.Fprintf(cli.stderr, "mail that waits has arrived and can be read now; it is filed once the network's plan is paid or its mail has moved to your own storage%s\n", more)
	}
	for _, message := range page.Messages {
		state := ""
		if !message.Seen {
			state = "unread"
		}
		cli.printf("%s\n", urMailLine(message.Id, urMailListTime(message.TimeMillis), state, message.From, message.Subject, message.Address))
	}
	if page.Unreadable != 0 {
		fmt.Fprintf(cli.stderr, "%d messages could not be read\n", page.Unreadable)
	}
	if page.NextCursor != "" {
		fmt.Fprintf(cli.stderr, "older messages: the same command with --cursor=%s\n", sidecar.HarnessSanitizeLine(page.NextCursor))
	}
	return nil
}

func runUrMailUnread(ctx context.Context, cli *urCli, options docopt.Opts) error {
	unread := &sidecar.MailInboxUnread{}
	params := &urMailNetworkParams{Network: urOptionString(options, "--network")}
	if err := cli.callDaemon(ctx, urMethodMailUnread, params, false, unread); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, unread)
	}
	for _, address := range unread.Addresses {
		cli.printf("%5d  %s\n", address.Unread, sidecar.HarnessSanitizeLine(address.Address))
	}
	for _, burner := range unread.Burners {
		cli.printf("%5d  %s\n", burner.Unread, sidecar.HarnessSanitizeLine(burner.Label))
	}
	if len(unread.Addresses)+len(unread.Burners) == 0 {
		cli.printf("nothing unread\n")
	}
	if !unread.Complete {
		fmt.Fprintf(cli.stderr, "counted in the newest messages only\n")
	}
	return nil
}

// The message id names.
func readUrMail(ctx context.Context, cli *urCli, network string, id string) (*sidecar.MailInboxRead, error) {
	reply := &urMailReadReply{}
	if err := cli.callDaemon(ctx, urMethodMailRead, &urMailReadParams{Network: network, Id: id}, false, reply); err != nil {
		return nil, err
	}
	if reply.Message == nil {
		return nil, errors.New("the daemon answered no message")
	}
	return reply.Message, nil
}

// <message>, a list in every form since one of them takes several.
func urMailMessageId(options docopt.Opts) string {
	ids := urOptionStrings(options, "<message>")
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

// What the daemon adds where it refuses mail.read to an agent's shell (its rule for that method).
const urMailAgentWords = "an agent reads and sends mail with its own mail tools"

// An agent's ur mail read, answered by its own tool with what that tool's rules allow. The daemon decides who asks, so an
// agent that comes here without its refusal, or a person with one, gains nothing.
func readUrMailAsAgent(ctx context.Context, cli *urCli, network string, id string, asJson bool) error {
	reply := &sidecar.HarnessCommandReply{}
	params := &sidecar.HarnessCommandParams{Network: network, Words: []string{"mail", "read", id}}
	if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodCommand, params, false, reply); err != nil {
		return err
	}
	return urPrintHarnessCommand(cli.stdout, reply, asJson)
}

func runUrMailRead(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	message, err := readUrMail(ctx, cli, network, urMailMessageId(options))
	if err != nil {
		if strings.Contains(err.Error(), urMailAgentWords) {
			return readUrMailAsAgent(ctx, cli, network, urMailMessageId(options), urOptionBool(options, "--json"))
		}
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, message)
	}
	printUrMail(cli, message)
	if message.Seen || !cli.stdoutIsTerminal() {
		return nil
	}
	seen := true
	if err := changeUrMail(ctx, cli, network, []string{message.Id}, sidecar.MailInboxFlags{Seen: &seen}); err != nil {
		fmt.Fprintf(cli.stderr, "it stays unread: %s\n", urErrorText(err))
	}
	return nil
}

// One message as a person reads it.
func printUrMail(cli *urCli, message *sidecar.MailInboxRead) {
	line := func(name string, value string) {
		if value != "" {
			cli.printf("%s\n", sidecar.HarnessSanitizeLine(name+": "+value))
		}
	}
	for _, name := range urMailHeaderNames {
		for _, header := range message.Headers {
			if strings.EqualFold(header.Name, name) {
				line(name, header.Value)
			}
		}
	}
	line("Arrived at", message.Address)
	line("Security", message.TlsStatement)
	line("Code", message.Code)
	for _, attachment := range message.Attachments {
		line("Attached", fmt.Sprintf("%s (%s, %d bytes)", attachment.Name, attachment.Type, attachment.ByteCount))
	}
	text := strings.Trim(urMailText(message.Text), "\n")
	if text == "" {
		text = "(no text)"
	}
	cli.printf("\n%s\n", text)
}

// A message's text as a terminal may show it, its lines ended by \n alone.
func urMailText(text string) string {
	return sidecar.HarnessSanitize(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text))
}

// Everything the daemon found for params, page by page on one session, which a search's cursor is bound to.
func searchUrMail(ctx context.Context, cli *urCli, params *urSearchParams, limit int) ([]*sidecar.SearchToolHit, *sidecar.SearchToolResult, error) {
	client, err := cli.connectDaemon(ctx, cli.hello(sidecar.DaemonModeControl), nil)
	if err != nil {
		return nil, nil, err
	}
	defer client.Close()
	hits := []*sidecar.SearchToolHit{}
	var last *sidecar.SearchToolResult
	for page := 0; page < cli.settings.SearchPageCount && len(hits) < limit; page += 1 {
		result := &sidecar.SearchToolResult{}
		err := func() error {
			callCtx, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
			defer cancel()
			return client.Call(callCtx, sidecar.DaemonMethodSearch, params, false, result)
		}()
		if err != nil {
			return nil, nil, err
		}
		for _, hit := range result.Hits {
			if hit.Doc.Type == "message" {
				hits = append(hits, hit)
			}
		}
		last = result
		if result.Status.Complete || result.Status.NextCursor == "" || len(result.Hits) == 0 {
			break
		}
		params.Cursor = result.Status.NextCursor
	}
	hits = hits[:min(len(hits), limit)]
	slices.SortStableFunc(hits, func(a *sidecar.SearchToolHit, b *sidecar.SearchToolHit) int { return strings.Compare(b.Time, a.Time) })
	return hits, last, nil
}

// A message that a search found, for --json.
type urMailFound struct {
	// what ur mail read takes, "" where the daemon names none
	Id      string `json:"id,omitempty"`
	Time    string `json:"time"`
	From    string `json:"from,omitempty"`
	Subject string `json:"subject,omitempty"`
	Snippet string `json:"snippet,omitempty"`
}

// ur mail search's --json.
type urMailSearchReply struct {
	Messages []*urMailFound `json:"messages"`
	// why some mail was not searched, none where all of it was
	Partial []string `json:"partial,omitempty"`
	// what of it was left out, where the daemon says so
	LeftOut *sidecar.SearchLeftOut `json:"left_out,omitempty"`
}

// The messages hits name.
func urMailFoundOf(hits []*sidecar.SearchToolHit) []*urMailFound {
	messages := []*urMailFound{}
	for _, hit := range hits {
		message := &urMailFound{Time: hit.Time, From: hit.Fields["from"], Subject: hit.Fields["subject"], Snippet: hit.Snippet}
		if month, id, ok := sidecar.ParseMailMessagePath(hit.Fields["path"]); ok {
			message.Id = sidecar.MailMessageRef{Month: month, Id: id}.String()
		}
		messages = append(messages, message)
	}
	return messages
}

// ur mail search (§16.10): the search ur search runs, of the person's own mail repos by name, which searches a repo that
// has no index by its message list and says what that leaves out. Recent mail unless --older asks for all of it.
// Untrusted text is always asked for, since a mail search shows little else: the daemon first taints the caller's runs,
// and it withholds sign-in mail by the person's own switch, as for ur search.
func runUrMailSearch(ctx context.Context, cli *urCli, options docopt.Opts) error {
	limit, err := urMailLimit(options)
	if err != nil {
		return err
	}
	if limit == 0 {
		limit = sidecar.DefaultSearchToolSettings().HitCount
	}
	older := urOptionBool(options, "--older")
	waitMs, err := urSearchWaitMs(cli, "")
	if err != nil {
		return err
	}
	params := &urSearchParams{Network: urOptionString(options, "--network"), Mail: true, SearchToolArgs: sidecar.SearchToolArgs{
		Query: urOptionString(options, "<query>"), Filters: &sidecar.SearchToolFilters{PathPrefix: urMailMessagePathPrefix},
		Latest: !older, More: older, Fuzzy: true, Untrusted: "include", Sort: "time", WaitMs: waitMs,
		Limit: min(limit, sidecar.DefaultSearchToolSettings().HitMaxCount),
	}}
	reply := &urMailSearchReply{}
	hits, last, err := searchUrMail(ctx, cli, params, limit)
	if err == nil {
		reply.Messages, reply.LeftOut, reply.Partial = urMailFoundOf(hits), urMailLeftOut(last), urSearchPartialReasons(last)
	} else if !strings.Contains(err.Error(), sidecar.MailOnReceiverCode) {
		return err
	} else if reply, err = findUrMail(ctx, cli, params, limit); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, reply)
	}
	switch {
	case len(reply.Messages) != 0:
	case len(reply.Partial) != 0:
		// never "no messages" over mail that wasn't searched
		cli.printf("no messages in what was searched\n")
	default:
		cli.printf("no messages\n")
	}
	for _, message := range reply.Messages {
		at := message.Time
		if sent, err := time.Parse(time.RFC3339, message.Time); err == nil {
			at = sidecar.ToolTimeText(sent)
		}
		id := message.Id
		if id == "" {
			id = "-"
		}
		cli.printf("%s\n", urMailLine(id, at, "", message.From, message.Subject, ""))
		if message.Snippet != "" {
			cli.printf("    %s\n", sidecar.HarnessSanitizeLine(message.Snippet))
		}
	}
	if 0 < len(reply.Partial) {
		fmt.Fprintf(cli.stderr, "not all mail was searched: %s\n", strings.Join(reply.Partial, ", "))
	} else if !older {
		fmt.Fprintf(cli.stderr, "recent mail alone was searched: --older searches all of it\n")
	}
	return nil
}

// The same search where the mail is another device's that this one is paired with: mail.find asks it, and searches what
// this device kept while that one is away. The newest first, as here.
func findUrMail(ctx context.Context, cli *urCli, search *urSearchParams, limit int) (*urMailSearchReply, error) {
	found := &urMailFindReply{}
	params := &urMailFindParams{Network: search.Network, MailFindArgs: sidecar.MailFindArgs{Text: search.Query, Older: search.More, Limit: limit}}
	if err := cli.callDaemon(ctx, urMethodMailFind, params, false, found); err != nil {
		return nil, err
	}
	reply := &urMailSearchReply{Messages: []*urMailFound{}, LeftOut: found.LeftOut}
	slices.SortStableFunc(found.Hits, func(a *sidecar.MailFindHit, b *sidecar.MailFindHit) int {
		return cmp.Compare(b.TimeMillis, a.TimeMillis)
	})
	for _, hit := range found.Hits {
		message := &urMailFound{Id: hit.Id, From: hit.From, Subject: hit.Subject, Snippet: hit.Snippet}
		if hit.TimeMillis != 0 {
			message.Time = time.UnixMilli(hit.TimeMillis).UTC().Format(time.RFC3339)
		}
		reply.Messages = append(reply.Messages, message)
	}
	reply.Partial = urSearchLeftOutReasons(found.LeftOut)
	switch {
	case found.Kept:
		reply.Partial = append(reply.Partial, "the computer that has your mail is away, so only what this device keeps of it was searched")
	case found.Limited && found.LeftOut == nil:
		reply.Partial = append(reply.Partial, "there may be more")
	}
	return reply, nil
}

// What the search left out of the person's mail, every repo's together; nil for nothing. A repo of mail that it couldn't
// search at all is mail that couldn't be read, and is said so in place of naming this command.
func urMailLeftOut(result *sidecar.SearchToolResult) *sidecar.SearchLeftOut {
	var leftOut *sidecar.SearchLeftOut
	for _, coverage := range result.Coverage {
		if coverage.Mail && coverage.LeftOut == nil && slices.Contains(urSearchGapReasons, coverage.State) {
			coverage.LeftOut = &sidecar.SearchLeftOut{Unread: true}
		}
		leftOut = leftOut.With(coverage.LeftOut)
	}
	return leftOut
}

// What each message's path begins with (sidecar.MailMessagePath), which keeps a search to mail.
const urMailMessagePathPrefix = "m/"

// Changes flags of the messages ids name. A command typed at a terminal is the person's own act and each change can be
// taken back, so nothing more is asked, but without a terminal it changes nothing; the daemon refuses an agent's.
func changeUrMail(ctx context.Context, cli *urCli, network string, ids []string, flags sidecar.MailInboxFlags) error {
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	tty.Close()
	params := &urMailFlagsParams{Network: network, Ids: slices.Clone(ids), MailInboxFlags: flags}
	return cli.callDaemon(ctx, urMethodMailFlags, params, true, &sidecar.MailInboxFlagsResult{})
}
