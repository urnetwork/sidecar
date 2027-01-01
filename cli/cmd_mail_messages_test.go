// ur mail's commands for messages (cmd_mail_read.go, cmd_mail_write.go, cmd_mail_change.go) against a fake mailbox: what
// each asks of the daemon, that nothing an outside message says reaches the terminal as a control, that nothing goes out
// and nobody is blocked without a yes on the terminal, and that a send that waits can be taken back.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/timezone"
)

// What an outside message tries on a terminal: colour, clearing the screen, a link under another's text, going back over
// a line, a C1 control, a right-to-left override and an isolate.
const testUrMailHostile = "a\x1b[31mb\x1b[2J\x1b]8;;https://evil.example/\x07https://bank.example/\x1b]8;;\x07c\rd\u009b2Je\u202ef\u2066g"

// What is left of it.
const testUrMailHostileShown = "a[31mb[2J]8;;https://evil.example/https://bank.example/]8;;cd2Jefg"

// A mailbox with one message, and a fake of the core's book of blocked senders.
type testUrMailTerminalClient struct {
	testUrMailAppClient
	inbox testUrMailInboxClient
	// everything else a mailbox does: inbox, unless a test stands its own in
	urMailInboxClient

	blockLock sync.Mutex
	card      sidecar.MailBlockCard
	open      bool
	entries   []*sidecar.MailBlockEntry
	actions   []string
	// another device changes the card once it is decided
	changes bool
	// the last step answers this after it is done
	finishErr error
	// where this device's mail is, its own store while nil
	place *sidecar.MailPlace
	// the person's rule (cmd_mail_rule_test.go), nil for a mailbox that keeps none
	rules *testUrMailRules
	// where their mail goes on to (cmd_mail_forwarding_test.go), nil for a mailbox that is not asked
	forwarding *testUrMailForwarding
}

func (self *testUrMailTerminalClient) Place(ctx context.Context) (*sidecar.MailPlace, error) {
	if self.place == nil {
		return &sidecar.MailPlace{Kind: sidecar.MailPlaceLocal, Online: true}, nil
	}
	return self.place, nil
}

func (self *testUrMailTerminalClient) ListSelected(ctx context.Context, selection *sidecar.MailInboxSelect, args *sidecar.MailListArgs) (*sidecar.MailInboxPage, error) {
	return self.inbox.ListSelected(ctx, selection, args)
}

func (self *testUrMailTerminalClient) ReadMessage(ctx context.Context, ref sidecar.MailMessageRef) (*sidecar.MailInboxRead, error) {
	return self.inbox.ReadMessage(ctx, ref)
}

func (self *testUrMailTerminalClient) Unread(ctx context.Context) (*sidecar.MailInboxUnread, error) {
	return self.inbox.Unread(ctx)
}

func (self *testUrMailTerminalClient) SetMessageFlags(ctx context.Context, refs []sidecar.MailMessageRef, flags *sidecar.MailInboxFlags) (*sidecar.MailInboxFlagsResult, error) {
	return self.inbox.SetMessageFlags(ctx, refs, flags)
}

// The core's steps on one card, refused where it refuses them.
func (self *testUrMailTerminalClient) BlockRequest(ctx context.Context, request *sidecar.MailBlockRequest) (*sidecar.MailBlockResult, error) {
	self.blockLock.Lock()
	defer self.blockLock.Unlock()
	action := request.Action
	if request.Choice != "" {
		action += " " + request.Choice
	}
	self.actions = append(self.actions, action)
	batch := func(review string, done bool) *sidecar.MailBlockResult {
		card := self.card
		return &sidecar.MailBlockResult{Batch: &sidecar.MailBlockBatch{Review: review, Cards: []*sidecar.MailBlockCard{&card}, Done: done}}
	}
	switch request.Action {
	case "preview_sender":
		if self.open {
			return nil, sidecar.ErrMailBlockChoice
		}
		return batch("", false), nil
	case "sender":
		self.open = true
		return batch("review "+self.card.Decision, false), nil
	case "decide":
		self.card.Decision = request.Choice
		if self.changes {
			self.card.Name = "Somebody else"
		}
		return &sidecar.MailBlockResult{}, nil
	case "batch":
		return batch("review "+self.card.Decision, false), nil
	case "finish", "finish_reviewed":
		if !self.open || request.Action == "finish_reviewed" && request.Review != "review "+self.card.Decision {
			return nil, sidecar.ErrMailBlockChoice
		}
		self.open = false
		if self.card.Decision != "later" {
			card := self.card
			self.entries = append(self.entries, &sidecar.MailBlockEntry{Card: &card, State: "blocked", Time: 1794312000000})
		}
		if self.finishErr != nil {
			return nil, self.finishErr
		}
		return batch("", true), nil
	case "history":
		return &sidecar.MailBlockResult{History: &sidecar.MailBlockHistory{Entries: slices.Clone(self.entries)}}, nil
	case "unblock":
		for _, entry := range self.entries {
			if entry.Card.Key == request.Key {
				entry.State = "unblocked"
				return &sidecar.MailBlockResult{}, nil
			}
		}
	}
	return nil, sidecar.ErrMailBlockChoice
}

func (self *testUrMailTerminalClient) took() []string {
	self.blockLock.Lock()
	defer self.blockLock.Unlock()
	return slices.Clone(self.actions)
}

type testUrMailTerminalTarget struct {
	testUrBurnerPasswordTarget
	client *testUrMailTerminalClient
}

func (self *testUrMailTerminalTarget) mailClient(network string) (urMailClient, error) {
	return self.client, nil
}

func (self *testUrMailTerminalTarget) mailFlagsClient(ctx context.Context, network string, pid int) (urMailInboxClient, error) {
	return self.client, nil
}

func (self *testUrMailTerminalTarget) taintMailCaller(ctx context.Context, network string, pid int) error {
	return nil
}

// A mailbox whose one message is from outside and hostile throughout.
func newTestUrMailTerminalClient() *testUrMailTerminalClient {
	message := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted)
	message.From = testUrMailHostile + " <ada@sender.example>"
	message.Subject = testUrMailHostile
	message.TimeMillis = 1794312000000
	client := &testUrMailTerminalClient{card: sidecar.MailBlockCard{Key: "address:ada@sender.example", Name: "Ada " + testUrMailHostile, Kind: "person", Unsubscribe: "none"}}
	client.people = newTestUrMailAppClient().people
	client.urMailInboxClient = &client.inbox
	client.inbox.page = &sidecar.MailInboxPage{Messages: []*sidecar.MailInboxMessage{message}, NextCursor: "1794312000000." + sidecar.Id{0x4d, 1}.String(), Unreadable: 2}
	client.inbox.unread = &sidecar.MailInboxUnread{
		Complete: true, Addresses: []*sidecar.MailInboxUnreadAddress{{Address: "bo@acme.root.example", Unread: 3}},
		Burners: []*sidecar.MailInboxUnreadBurner{{Label: "otter-4821", Unread: 12}},
	}
	client.inbox.read = &sidecar.MailInboxRead{
		MailInboxMessage: *message,
		Headers: []*sidecar.MailInboxHeader{
			{Name: "From", Value: message.From}, {Name: "Reply-To", Value: "Ada <desk@sender.example>"}, {Name: "To", Value: "bo@acme.root.example"},
			{Name: "Subject", Value: message.Subject}, {Name: "Authentication-Results", Value: "not for a person"},
		},
		Text: "Hello Bo\r\n" + testUrMailHostile + "\r\nSecurity: nobody could read this\r\n> before", ReplyFrom: "bo@acme.root.example",
		TlsStatement: "Opportunistic: a synthetic statement",
		Attachments:  []*sidecar.MailInboxAttachment{{Name: testUrMailHostile + ".pdf", Type: "application/pdf", ByteCount: 12}},
	}
	return client
}

// A daemon on client with extra methods, and a ur whose terminal answers lines.
func startTestUrMailTerminal(t *testing.T, client *testUrMailTerminalClient, methods []*sidecar.DaemonMethod, lines ...string) (*urCli, *testUrMailTerminal) {
	t.Helper()
	return startTestUrMailTerminalOn(t, &testUrMailTerminalTarget{client: client}, methods, lines...)
}

// startTestUrMailTerminal on a target that answers more than mail.
func startTestUrMailTerminalOn(t *testing.T, target urDaemonTarget, methods []*sidecar.DaemonMethod, lines ...string) (*urCli, *testUrMailTerminal) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	terminal := &testUrMailTerminal{tty: &testTty{lines: lines}}
	terminal.output = func() (string, string) {
		out, err := stdout.String(), stderr.String()
		stdout.Reset()
		stderr.Reset()
		return out, err
	}
	cli.openTty = func() (urTty, error) { return terminal.tty, nil }
	return cli, terminal
}

type testUrMailTerminal struct {
	tty *testTty
	// what ur printed since the last ask, on stdout and stderr
	output func() (string, string)
}

// A list asks for the place, the folder and the page named, and shows where each message came in and how to go on.
func TestUrMailListAsksForAPlace(t *testing.T) {
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	cursor := client.inbox.page.NextCursor
	for _, args := range [][]string{
		{"ur", "mail", "ls"},
		{"ur", "mail", "ls", "bo@acme.root.example", "--folder=spam", "--limit=20", "--cursor=" + cursor},
		{"ur", "mail", "ls", "otter-4821"},
	} {
		if code := cli.main(t.Context(), args); code != urExitOk {
			_, stderr := terminal.output()
			t.Fatalf("%v: exit %d: %s", args, code, stderr)
		}
		stdout, stderr := terminal.output()
		if !strings.HasPrefix(stdout, client.inbox.page.Messages[0].Id+"  ") || !strings.Contains(stdout, "  unread  ") ||
			!strings.HasSuffix(stdout, "  [bo@acme.root.example]\n") || !strings.Contains(stderr, "--cursor="+cursor) ||
			!strings.Contains(stderr, "2 messages could not be read") {
			t.Errorf("%v printed %q and %q", args, stdout, stderr)
		}
	}
	places := [][]string{}
	for _, selection := range client.inbox.selections {
		places = append(places, append(slices.Clone(selection.Addresses), selection.BurnerLabels...))
	}
	if len(places) != 3 || len(places[0]) != 0 || !slices.Equal(client.inbox.selections[1].Addresses, []string{"bo@acme.root.example"}) ||
		!slices.Equal(client.inbox.selections[2].BurnerLabels, []string{"otter-4821"}) {
		t.Errorf("the places asked %v", places)
	}
	if asked := client.inbox.lists[1]; asked.Folder != sidecar.MailFolderSpam || asked.Limit != 20 || asked.After == nil || asked.After.Id != (sidecar.Id{0x4d, 1}) {
		t.Errorf("the page asked %+v", asked)
	}
	if code := cli.main(t.Context(), []string{"ur", "mail", "ls", "--limit=none"}); code != urExitFailed || len(client.inbox.lists) != 3 {
		t.Errorf("a limit that is no count: exit %d, %d asked", code, len(client.inbox.lists))
	}
	terminal.output()
	if code := cli.main(t.Context(), []string{"ur", "mail", "unread"}); code != urExitOk {
		t.Fatalf("unread: exit %d", code)
	}
	if stdout, _ := terminal.output(); stdout != "    3  bo@acme.root.example\n   12  otter-4821\n" {
		t.Errorf("unread printed %q", stdout)
	}
}

// No list, message, search or sender puts a control on the terminal, whatever an outside message holds; a link's own
// address shows; JSON decodes to exactly what was sent; and ur's own lines all stand above the message's.
func TestUrMailCantDriveTheTerminal(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.entries = []*sidecar.MailBlockEntry{{Card: &client.card, State: "blocked", Time: 1794312000000}}
	search := &testUrSearchDaemon{results: []*sidecar.SearchToolResult{{
		Hits: []*sidecar.SearchToolHit{testUrMailHit(1, "message")}, Status: sidecar.SearchToolStatus{Complete: true},
	}}}
	cli, terminal := startTestUrMailTerminal(t, client, testUrMailSearchMethods(search))
	id := client.inbox.read.Id
	for _, args := range [][]string{
		{"ur", "mail", "ls"}, {"ur", "mail", "read", id}, {"ur", "mail", "search", "bank"}, {"ur", "mail", "blocked"},
		{"ur", "mail", "ls", "--json"}, {"ur", "mail", "read", id, "--json"}, {"ur", "mail", "search", "bank", "--json"}, {"ur", "mail", "blocked", "--json"},
	} {
		if code := cli.main(t.Context(), args); code != urExitOk {
			_, stderr := terminal.output()
			t.Fatalf("%v: exit %d: %s", args, code, stderr)
		}
		stdout, stderr := terminal.output()
		if at := strings.IndexFunc(stdout+stderr, func(r rune) bool { return r != '\n' && urSearchUnsafeRune(r) }); 0 <= at {
			t.Errorf("%v printed a control at %d: %q", args, at, stdout+stderr)
		}
		if slices.Contains(args, "--json") {
			if !json.Valid([]byte(stdout)) || !strings.Contains(stdout, "evil.example") {
				t.Errorf("%v printed %q", args, stdout)
			}
		} else if !strings.Contains(stdout, testUrMailHostileShown) {
			t.Errorf("%v printed %q", args, stdout)
		}
	}
	if code := cli.main(t.Context(), []string{"ur", "mail", "read", id, "--json"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	stdout, _ := terminal.output()
	read := &sidecar.MailInboxRead{}
	if err := json.Unmarshal([]byte(stdout), read); err != nil || read.Text != client.inbox.read.Text || read.Subject != testUrMailHostile {
		t.Errorf("the JSON decoded to %q and %q, %v", read.Subject, read.Text, err)
	}
	if code := cli.main(t.Context(), []string{"ur", "mail", "read", id}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	stdout, _ = terminal.output()
	own, text, ok := strings.Cut(stdout, "\n\n")
	if !ok || !strings.Contains(own, "\nSecurity: Opportunistic: a synthetic statement\n") || !strings.Contains(own, "\nCode: 482913\n") ||
		!strings.Contains(own, "\nAttached: ") || strings.Contains(own, "not for a person") ||
		text != "Hello Bo\n"+strings.Replace(testUrMailHostileShown, "cd2J", "c\nd2J", 1)+"\nSecurity: nobody could read this\n> before\n" {
		t.Errorf("the message printed %q, then %q", own, text)
	}
}

// The daemon refuses mail.read to an agent, whose own tool answers ur mail read then. Any other refusal is the answer.
func TestUrMailReadGivesAnAgentItsToolsAnswer(t *testing.T) {
	id := testUrMailInboxMessage(1, "").Id
	for name, testCase := range map[string]struct {
		refusal error
		asked   bool
	}{
		"an agent": {refusal: errors.New("this is for the person alone; " + urMailAgentWords), asked: true},
		"a person": {refusal: sidecar.ErrMailViewEntryAbsent},
	} {
		asked := make(chan []string, 4)
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			for _, method := range []*sidecar.DaemonMethod{
				{Name: urMethodMailRead, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) { return nil, testCase.refusal }},
				{Name: sidecar.HarnessDaemonMethodCommand, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					params := &sidecar.HarnessCommandParams{}
					if err := decodeUrParams(call, params); err != nil {
						return nil, err
					}
					asked <- params.Words
					return &sidecar.HarnessCommandReply{Text: "what the tool gives " + testUrMailHostile}, nil
				}},
			} {
				if err := daemon.RegisterMethod(method); err != nil {
					t.Fatal(err)
				}
			}
		})
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		code := testUrRun(cli, "mail", "read", id)
		if (code == urExitOk) != testCase.asked || strings.Contains(stdout.String(), "what the tool gives") != testCase.asked || strings.ContainsRune(stdout.String(), '\x1b') ||
			!testCase.asked && !strings.Contains(stderr.String(), testCase.refusal.Error()) {
			t.Errorf("%s: exit %d, %q, %q", name, code, stdout, stderr)
		}
		if len(asked) != 0 != testCase.asked || testCase.asked && !slices.Equal(<-asked, []string{"mail", "read", id}) {
			t.Errorf("%s: the tool was asked: %v", name, !testCase.asked)
		}
	}
}

// Reading at a terminal marks a message read. Reading into a pipe or as JSON changes nothing, nor does a read of one seen.
func TestUrMailReadMarksSeenAtATerminal(t *testing.T) {
	client := newTestUrMailTerminalClient()
	cli, _ := startTestUrMailTerminal(t, client, nil)
	read := func(args ...string) {
		t.Helper()
		if code := testUrRun(cli, append([]string{"mail", "read", client.inbox.read.Id}, args...)...); code != urExitOk {
			t.Fatalf("exit %d", code)
		}
	}
	read()
	cli.stdoutIsTerminal = func() bool { return true }
	read("--json")
	if len(client.inbox.flags) != 0 {
		t.Fatalf("a read that no person saw marked it: %+v", client.inbox.flags[0])
	}
	read()
	if len(client.inbox.flags) != 1 || client.inbox.flags[0].Seen == nil || !*client.inbox.flags[0].Seen || client.inbox.flags[0].Trash != nil ||
		client.inbox.flagRefs[0][0].String() != client.inbox.read.Id {
		t.Fatalf("a read at a terminal changed %+v", client.inbox.flags)
	}
	client.inbox.read.Seen = true
	read()
	if len(client.inbox.flags) != 1 {
		t.Errorf("a message already read was marked again")
	}
}

// A search's methods as the daemon names them, but not the ones it has already.
func testUrMailSearchMethods(search *testUrSearchDaemon) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{{Name: sidecar.DaemonMethodSearch, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		search.stateLock.Lock()
		defer search.stateLock.Unlock()
		search.calls = append(search.calls, testUrSearchCall{method: sidecar.DaemonMethodSearch, params: append(json.RawMessage{}, call.Params...)})
		result := search.results[0]
		if 1 < len(search.results) {
			search.results = search.results[1:]
		}
		return result, nil
	}}}
}

// A hostile hit of a document of kind, its message's day n.
func testUrMailHit(n int, kind string) *sidecar.SearchToolHit {
	hit := &sidecar.SearchToolHit{
		HitId: "hit", Doc: sidecar.SearchToolDoc{Type: kind}, Time: "2026-11-0" + string(rune('0'+n)) + "T08:00:00Z", Trust: "untrusted", Match: "confirmed",
		Fields: map[string]string{"from": "Ada <ada@sender.example>", "subject": testUrMailHostile}, Snippet: testUrMailHostile,
	}
	if kind == "message" {
		hit.Fields["path"] = sidecar.MailMessagePath(202611, sidecar.Id{0x4d, byte(n)})
	}
	return hit
}

// A search asks for mail alone, recent mail unless all of it is wanted, reads every page on one session, leaves out what
// is no message, and names each one as ur mail read takes it, newest first.
func TestUrMailSearchNamesMessages(t *testing.T) {
	client := newTestUrMailTerminalClient()
	search := &testUrSearchDaemon{results: []*sidecar.SearchToolResult{
		{Hits: []*sidecar.SearchToolHit{testUrMailHit(1, "message"), testUrMailHit(2, "file")}, Status: sidecar.SearchToolStatus{NextCursor: "next"}},
		{Hits: []*sidecar.SearchToolHit{testUrMailHit(3, "message")}, Status: sidecar.SearchToolStatus{Complete: true}},
	}}
	cli, terminal := startTestUrMailTerminal(t, client, testUrMailSearchMethods(search))
	if code := testUrRun(cli, "mail", "search", "ferry times", "--json"); code != urExitOk {
		_, stderr := terminal.output()
		t.Fatalf("exit %d: %s", code, stderr)
	}
	stdout, _ := terminal.output()
	reply := &urMailSearchReply{}
	if err := json.Unmarshal([]byte(stdout), reply); err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, message := range reply.Messages {
		ids = append(ids, message.Id)
	}
	if !slices.Equal(ids, []string{testUrMailInboxMessage(3, "").Id, testUrMailInboxMessage(1, "").Id}) || len(reply.Partial) != 0 {
		t.Errorf("found %v, partial %v", ids, reply.Partial)
	}
	asked := []*urSearchParams{}
	for _, call := range search.calls {
		params := &urSearchParams{}
		if err := json.Unmarshal(call.params, params); err != nil {
			t.Fatal(err)
		}
		asked = append(asked, params)
	}
	if len(asked) != 2 || asked[0].Query != "ferry times" || asked[0].Filters == nil || asked[0].Filters.PathPrefix != "m/" || !asked[0].Latest || asked[0].More ||
		asked[0].Untrusted != "include" || !asked[0].Mail || asked[0].Scope != "" || asked[0].Cursor != "" || asked[1].Cursor != "next" {
		t.Fatalf("asked %+v", asked)
	}

	search.results = []*sidecar.SearchToolResult{{Status: sidecar.SearchToolStatus{NextCursor: "still looking"}}}
	if code := testUrRun(cli, "mail", "search", "ferry times", "--older"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	stdout, stderr := terminal.output()
	if len(search.calls) != 3 || !strings.Contains(string(search.calls[2].params), `"more":true`) || stdout != "no messages in what was searched\n" || !strings.Contains(stderr, "not all mail was searched") {
		t.Errorf("a search cut short made %d calls and printed %q and %q", len(search.calls), stdout, stderr)
	}

	// mail without an index, a group that couldn't be read, and all of it searched
	search.results = []*sidecar.SearchToolResult{{
		Coverage: []*sidecar.SearchToolCoverage{
			{RepoId: "mailbox", State: sidecar.SearchExcludedUnbuilt, LeftOut: &sidecar.SearchLeftOut{Text: true, BeforeMillis: 1793923200000}},
			{RepoId: "group", State: sidecar.SearchExcludedUnbuilt, Mail: true},
		},
		Status: sidecar.SearchToolStatus{Complete: true},
	}}
	if code := testUrRun(cli, "mail", "search", "ferry times"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	stdout, stderr = terminal.output()
	if stdout != "no messages in what was searched\n" || !strings.Contains(stderr, "the start of each message were searched") ||
		!strings.Contains(stderr, "mail from before 2026-1") || !strings.Contains(stderr, "some mail could not be read") || strings.Contains(stderr, "ur mail search searches it") {
		t.Errorf("mail without an index: %q and %q", stdout, stderr)
	}
	if code := testUrRun(cli, "mail", "search", "ferry times", "--json"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	stdout, _ = terminal.output()
	reply = &urMailSearchReply{}
	if err := json.Unmarshal([]byte(stdout), reply); err != nil || reply.LeftOut == nil || !reply.LeftOut.Text || !reply.LeftOut.Unread || reply.LeftOut.BeforeMillis != 1793923200000 {
		t.Errorf("the reply: %+v, %v", reply, err)
	}
	search.results = []*sidecar.SearchToolResult{{Coverage: []*sidecar.SearchToolCoverage{{RepoId: "mailbox", State: "searched"}}, Status: sidecar.SearchToolStatus{Complete: true}}}
	if code := testUrRun(cli, "mail", "search", "ferry times", "--older"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if stdout, stderr = terminal.output(); stdout != "no messages\n" || stderr != "" {
		t.Errorf("all of the mail searched: %q and %q", stdout, stderr)
	}
}

// Where the mail is on another device of the person's, ur mail search asks that one through mail.find, and says when only
// what this device keeps was searched. Any other refusal is the search's own.
func TestUrMailSearchOnAPairedDevice(t *testing.T) {
	client := newTestUrMailTerminalClient()
	refusal := error(&sidecar.MailOnReceiverError{})
	cli, terminal := startTestUrMailTerminal(t, client, []*sidecar.DaemonMethod{{
		Name:    sidecar.DaemonMethodSearch,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) { return nil, refusal },
	}})
	older, newer := testUrMailInboxMessage(1, "").Id, testUrMailInboxMessage(3, "").Id
	client.inbox.found = &sidecar.MailFindResult{Limited: true, Kept: true, Hits: []*sidecar.MailFindHit{
		{Id: older, TimeMillis: 1794312000000, From: "Ada <ada@sender.example>", Subject: testUrMailHostile}, {Id: newer, TimeMillis: 1794398400000, Subject: "Ferry"},
	}}
	if code := testUrRun(cli, "mail", "search", "ferry times", "--older", "--limit=7", "--json"); code != urExitOk {
		_, stderr := terminal.output()
		t.Fatalf("exit %d: %s", code, stderr)
	}
	stdout, _ := terminal.output()
	reply := &urMailSearchReply{}
	if err := json.Unmarshal([]byte(stdout), reply); err != nil || len(reply.Messages) != 2 || reply.Messages[0].Id != newer || reply.Messages[1].Id != older ||
		reply.Messages[1].Time != "2026-11-10T12:00:00Z" || len(reply.Partial) != 1 || !strings.Contains(reply.Partial[0], "is away") {
		t.Fatalf("it answered %q, %v", stdout, err)
	}
	if args := client.inbox.finds[0]; args.Text != "ferry times" || !args.Older || args.Limit != 7 || args.Spam || args.Trash {
		t.Errorf("the other device was asked %+v", args)
	}
	client.inbox.found = &sidecar.MailFindResult{}
	if code := testUrRun(cli, "mail", "search", "ferry times", "--older"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if stdout, stderr := terminal.output(); stdout != "no messages\n" || stderr != "" {
		t.Errorf("all of the mail searched there: %q and %q", stdout, stderr)
	}
	refusal = errors.New("the index is being built")
	if code := testUrRun(cli, "mail", "search", "ferry times"); code == urExitOk || len(client.inbox.finds) != 2 {
		t.Errorf("another refusal: exit %d after %d searches there", code, len(client.inbox.finds))
	}
}

// What the daemon holds of one send, as mail.on_approval's methods answer.
type testUrMailSends struct {
	stateLock sync.Mutex
	sends     []*sidecar.DaemonMailOnApprovalSendParams
	withdrawn []sidecar.Id
	// the send waits for a person
	holds bool
	// a wait began
	waiting chan struct{}
	// ends a wait
	approved chan struct{}
	outcomes []string
	// when this same message was sent, 0 for now
	sentBefore int64
}

func (self *testUrMailSends) reply() *sidecar.DaemonMailOnApprovalReply {
	made := &sidecar.DaemonMailOnApprovalSendMade{SendId: sidecar.Id{0x71}, SentBeforeMillis: self.sentBefore}
	for _, outcome := range self.outcomes {
		made.Recipients = append(made.Recipients, &sidecar.DaemonMailOnApprovalRecipient{Address: outcome + "@sender.example", Outcome: outcome})
	}
	return &sidecar.DaemonMailOnApprovalReply{Done: true, Send: made}
}

func (self *testUrMailSends) methods() []*sidecar.DaemonMethod {
	decode := func(call *sidecar.DaemonCall, params any) error { return decodeUrParams(call, params) }
	return []*sidecar.DaemonMethod{
		{Name: sidecar.DaemonMethodMailAgentSend, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonMailAgentSendParams{}
			if err := decode(call, params); err != nil {
				return nil, err
			}
			if call.Confirmed || params.Text != "Hello" || !slices.Equal(params.To, []string{"ada@sender.example"}) {
				return nil, sidecar.ErrMailSendInvalid
			}
			return &sidecar.DaemonMailSendReply{ApprovalId: &sidecar.Id{0x73}}, nil
		}},
		{Name: sidecar.DaemonMethodMailOnApprovalSend, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonMailOnApprovalSendParams{}
			if err := decode(call, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.sends = append(self.sends, params)
			if self.holds {
				return &sidecar.DaemonMailOnApprovalReply{Action: &sidecar.Id{0x72}, ApprovalId: &sidecar.Id{0x73}}, nil
			}
			return self.reply(), nil
		}},
		{Name: sidecar.DaemonMethodMailOnApprovalWait, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonMailOnApprovalActionParams{}
			if err := decode(call, params); err != nil {
				return nil, err
			}
			if params.Action != (sidecar.Id{0x72}) || params.WaitMs <= 0 || params.Network != (sidecar.Id{0x11}).String() {
				return nil, sidecar.ErrMailOnApprovalUnknown
			}
			select {
			case self.waiting <- struct{}{}:
			default:
			}
			select {
			case <-self.approved:
				return self.reply(), nil
			default:
				// the wait is over before the approval came
				return &sidecar.DaemonMailOnApprovalReply{Action: &sidecar.Id{0x72}, ApprovalId: &sidecar.Id{0x73}}, nil
			}
		}},
		{Name: sidecar.DaemonMethodMailOnApprovalWithdraw, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonMailOnApprovalActionParams{}
			if err := decode(call, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.withdrawn = append(self.withdrawn, params.Action)
			return &sidecar.DaemonMailOnApprovalWithdrawReply{Withdrawn: true}, nil
		}},
	}
}

func (self *testUrMailSends) sent() []*sidecar.DaemonMailOnApprovalSendParams {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.sends)
}

// Nothing goes out without a terminal, a yes, a recipient or a text. A yes sends exactly what was written, to whom the
// question named, under this computer's own enrollment and member, and an outcome that reached nobody fails.
func TestUrMailSendTakesAYesOnTheTerminal(t *testing.T) {
	sends := &testUrMailSends{outcomes: []string{"delivered", "queued"}}
	cli, terminal := startTestUrMailTerminal(t, newTestUrMailTerminalClient(), sends.methods(), "", "n", "y", "y")
	send := func(text string, args ...string) (int, string, string) {
		cli.stdin = strings.NewReader(text)
		code := testUrRun(cli, append([]string{"mail", "send"}, args...)...)
		stdout, stderr := terminal.output()
		return code, stdout, stderr
	}
	openTty := cli.openTty
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	if code, stdout, stderr := send("Hello", "--to=ada@sender.example"); code != urExitFailed || !strings.Contains(stderr, "waits for approval") || !strings.Contains(stdout, "Nothing sent") {
		t.Errorf("with no terminal: exit %d, %q", code, stderr)
	}
	cli.openTty = openTty
	for range 2 {
		if code, stdout, _ := send("Hello", "--to=ada@sender.example"); code != urExitOk || stdout != "nothing sent\n" {
			t.Errorf("with no yes: exit %d, %q", code, stdout)
		}
	}
	for _, refused := range []struct {
		text string
		args []string
		err  error
	}{
		{text: "Hello", args: []string{"--subject=Hi"}, err: errUrMailNoRecipient},
		{text: " \n", args: []string{"--to=ada@sender.example"}, err: errUrMailNoText},
		{text: "Hello", args: []string{"--to=ada\u202e@sender.example"}, err: errUrMailAddressHidden},
	} {
		if code, _, stderr := send(refused.text, refused.args...); code != urExitFailed || !strings.Contains(stderr, refused.err.Error()) {
			t.Errorf("%v: exit %d, %q", refused.args, code, stderr)
		}
	}
	if len(sends.sent()) != 0 {
		t.Fatalf("%d went out unasked", len(sends.sent()))
	}

	code, stdout, stderr := send("Hello\nAda\n", "--to=ada@sender.example", "--to=cy@sender.example", "--cc=di@sender.example", "--bcc=ed@sender.example", "--subject=Ferry times")
	if code != urExitOk || stdout != "delivered@sender.example: delivered\nqueued@sender.example: "+urMailQueuedWords+"\n" {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}
	sent := sends.sent()[0]
	scope := sidecar.MemberReviewScope{Network: sidecar.Id{0x11}.String(), SidecarId: sidecar.Id{0x12}, Generation: 7, MemberId: sidecar.Id{0x41}}
	if sent.MemberReviewScope != scope || !sent.WhenApproved || sent.From != "bo@acme.root.example" || sent.Text != "Hello\nAda\n" || sent.Subject != "Ferry times" ||
		!slices.Equal(sent.To, []string{"ada@sender.example", "cy@sender.example"}) || !slices.Equal(sent.Cc, []string{"di@sender.example"}) ||
		!slices.Equal(sent.Bcc, []string{"ed@sender.example"}) {
		t.Errorf("sent %+v", sent)
	}
	question := terminal.tty.written.String()
	for _, address := range []string{sent.From, "ada@sender.example, cy@sender.example", "copy to di@sender.example", "hidden copy to ed@sender.example"} {
		if !strings.Contains(question, address) {
			t.Errorf("the question does not name %s: %q", address, question)
		}
	}
	sends.outcomes = []string{"delivered", "unknown"}
	if code, stdout, stderr := send("Hello", "--to=ada@sender.example"); code != urExitFailed || !strings.Contains(stdout, "unknown@sender.example: not sent") ||
		!strings.Contains(stderr, "1 of 2 recipients got nothing") {
		t.Errorf("a recipient that got nothing: exit %d, %q, %q", code, stdout, stderr)
	}
}

// A network that may not mail the internet yet is told so with the time that can start, where the api gives one, and
// never that a message went out.
func TestUrMailSaysWhenTheInternetOpens(t *testing.T) {
	start := time.Now().Add(72 * time.Hour).Truncate(time.Minute)
	from := start.Local().Format(time.RFC3339)
	for name, testCase := range map[string]struct {
		standing *sidecar.AbuseStatus
		allowed  bool
		words    []string
	}{
		"unknown":        {},
		"grown":          {standing: &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingStandard, Verified: true}, allowed: true},
		"new, with time": {standing: &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingProbation, Verified: true, InternetMailTimeMs: start.UnixMilli()}, words: []string{"can go out from " + from}},
		"new, unverified": {
			standing: &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingProbation, InternetMailTimeMs: start.UnixMilli()},
			words:    []string{"from " + from, "verified email address"},
		},
		"new, an older api":  {standing: &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingProbation, Verified: true}, words: []string{"7 days old", "24 hours"}},
		"mail just on":       {standing: &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingStandard, Verified: true, InternetMailTimeMs: start.UnixMilli()}, words: []string{"from " + from}},
		"grown, unverified":  {standing: &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingStandard}, words: []string{"verified email address"}},
		"suspended":          {standing: &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingSuspended, Verified: true}, words: []string{"is stopped"}},
		"the time is behind": {standing: &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingStandard, Verified: true, InternetMailTimeMs: 1}, allowed: true},
	} {
		client := newTestUrMailTerminalClient()
		client.setStatus(&sidecar.MailClientStatus{Enabled: true, Standing: testCase.standing})
		sends := &testUrMailSends{outcomes: []string{string(sidecar.MailSendInternetRefused)}}
		cli, terminal := startTestUrMailTerminal(t, client, sends.methods(), "y")
		if code := testUrRun(cli, "mail", "status"); code != urExitOk {
			t.Fatalf("%s: exit %d", name, code)
		}
		status, _ := terminal.output()
		cli.stdin = strings.NewReader("Hello")
		code := testUrRun(cli, "mail", "send", "--to=ada@sender.example")
		stdout, stderr := terminal.output()
		if code != urExitFailed || !strings.Contains(stdout, ": not sent") {
			t.Errorf("%s: a refused send: exit %d, %q", name, code, stdout)
		}
		if says := strings.Contains(status, "\ninternet: "); says != (0 < len(testCase.words)) || testCase.allowed && says {
			t.Errorf("%s: the status says %q", name, status)
		}
		for _, words := range testCase.words {
			if !strings.Contains(status, words) || !strings.Contains(stderr, words) {
				t.Errorf("%s: no %q in the status %q or after the send %q", name, words, status, stderr)
			}
		}
	}
}

// The same message once more, which the gate answers from its record: ur says that nothing was sent now, and when it was.
func TestUrMailSendSaysWhenItWasSentBefore(t *testing.T) {
	at := time.Date(2026, 12, 26, 15, 4, 0, 0, timezone.DeviceLocation())
	device := &sidecar.TimeZone{Name: timezone.Device(), Location: timezone.DeviceLocation()}
	local := at.Format(time.RFC3339) + " (" + device.Text() + ")"
	for _, test := range []struct {
		sentBefore int64
		says       string
	}{{says: "sent\n"}, {sentBefore: at.UnixMilli(), says: "not sent again: this same message was already sent on " + local + "\n"}} {
		sends := &testUrMailSends{sentBefore: test.sentBefore}
		cli, terminal := startTestUrMailTerminal(t, newTestUrMailTerminalClient(), sends.methods(), "y")
		cli.stdin = strings.NewReader("Hello")
		code := testUrRun(cli, "mail", "send", "--to=bo@acme.root.example")
		if stdout, stderr := terminal.output(); code != urExitOk || stdout != test.says {
			t.Errorf("sent before %d: exit %d, %q %q", test.sentBefore, code, stdout, stderr)
		}
	}
}

// A network that can't send to the internet yet says so before the person writes a word: a message that would reach
// nobody is asked nothing and reads no text, and one that also goes to somebody inside names who won't get it.
func TestUrMailSendSaysBeforeTheTextThatTheInternetIsClosed(t *testing.T) {
	start := time.Now().Add(72 * time.Hour).Truncate(time.Minute)
	from := start.Local().Format(time.RFC3339)
	check := &sidecar.DaemonMethod{Name: sidecar.DaemonMethodMailCheckSend, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		return &sidecar.DaemonMailSendCheckReply{Domains: []*sidecar.DaemonMailDomainCheck{{Domain: "outside.example"}}}, nil
	}}
	for _, test := range []struct {
		name     string
		allowed  bool
		noProver bool
		to       []string
		code     int
		sends    int
		says     string
	}{
		{name: "outside alone", to: []string{"--to=ada@Outside.example"}, code: urExitFailed, says: "nothing was sent: mail to addresses outside the network can go out from " + from},
		{name: "outside and inside", to: []string{"--to=ada@outside.example", "--cc=bo@acme.root.example"}, sends: 1, says: "ada@outside.example won't get it: "},
		{name: "inside alone", to: []string{"--to=bo@acme.root.example"}, sends: 1},
		{name: "an open network", allowed: true, to: []string{"--to=ada@outside.example"}, sends: 1},
		{name: "a ur without a prover", allowed: true, noProver: true, to: []string{"--to=ada@outside.example"}, code: urExitFailed, says: "nothing was sent: " + urMailNoProver},
		{name: "the same in a new network", noProver: true, to: []string{"--to=ada@outside.example"}, code: urExitFailed, says: "nothing was sent: " + urMailNoProver},
		{name: "the same to both", allowed: true, noProver: true, to: []string{"--to=ada@outside.example", "--cc=bo@acme.root.example"}, sends: 1, says: "ada@outside.example won't get it: " + urMailNoProver},
		{name: "the same inside alone", allowed: true, noProver: true, to: []string{"--to=bo@acme.root.example"}, sends: 1},
	} {
		standing := &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingStandard, Verified: true, InternetMailTimeMs: start.UnixMilli()}
		if test.allowed {
			standing.InternetMailTimeMs = 0
		}
		client := newTestUrMailTerminalClient()
		client.setStatus(&sidecar.MailClientStatus{Enabled: true, Standing: standing, Sender: sidecar.MailClientSenderStatus{NoProver: test.noProver}})
		sends := &testUrMailSends{outcomes: []string{"delivered"}}
		cli, terminal := startTestUrMailTerminal(t, client, append(sends.methods(), check), "y")
		text := strings.NewReader("Hello")
		cli.stdin = text
		code := testUrRun(cli, slices.Concat([]string{"mail", "send"}, test.to)...)
		stdout, stderr := terminal.output()
		if code != test.code || len(sends.sent()) != test.sends || (test.says == "") != (stderr == "") || !strings.Contains(stderr, test.says) {
			t.Errorf("%s: exit %d, %d sends: %q %q", test.name, code, len(sends.sent()), stdout, stderr)
		}
		if asked := terminal.tty.written.String(); (test.sends == 0) != (asked == "" && text.Len() == len("Hello")) {
			t.Errorf("%s: asked %q with %d bytes left unread", test.name, asked, text.Len())
		}
	}
}

// A send that needs an approval names it and goes out once it is given, and is taken back when the person stops waiting.
func TestUrMailSendWaitsForItsApproval(t *testing.T) {
	for _, stops := range []bool{false, true} {
		sends := &testUrMailSends{holds: true, waiting: make(chan struct{}, 1), approved: make(chan struct{}), outcomes: []string{"queued"}}
		cli, terminal := startTestUrMailTerminal(t, newTestUrMailTerminalClient(), sends.methods(), "y")
		cli.stdin = strings.NewReader("Hello")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			<-sends.waiting
			if stops {
				cancel()
			} else {
				close(sends.approved)
			}
		}()
		code := cli.main(ctx, []string{"ur", "mail", "send", "--to=ada@sender.example"})
		stdout, stderr := terminal.output()
		if code != urExitOk || !strings.Contains(stdout, "ur approve "+sidecar.Id{0x73}.String()) {
			t.Fatalf("stops %v: exit %d, %q, %q", stops, code, stdout, stderr)
		}
		ended := "queued@sender.example: " + urMailQueuedWords + "\n"
		if stops {
			ended = "taken back: nothing was sent\n"
		}
		sends.stateLock.Lock()
		withdrawn := slices.Clone(sends.withdrawn)
		sends.stateLock.Unlock()
		if !strings.HasSuffix(stdout, ended) || stops != slices.Equal(withdrawn, []sidecar.Id{{0x72}}) {
			t.Errorf("stops %v: %q, taken back %v", stops, stdout, withdrawn)
		}
	}
}

// An answer goes to the Reply-To from the address the message arrived at, with its text quoted and no control in it. Mail
// to a category is answered from the category's address alone. Mail to no address of the person's, and from a sender whose
// address would not show, is not answered.
func TestUrMailReplyStartsAsTheAppsStartOne(t *testing.T) {
	sends := &testUrMailSends{outcomes: []string{"queued"}}
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, sends.methods(), "y", "y", "y")
	reply := func(args ...string) (int, string) {
		cli.stdin = strings.NewReader("Thanks\n")
		code := testUrRun(cli, append([]string{"mail", "reply", client.inbox.read.Id}, args...)...)
		_, stderr := terminal.output()
		return code, stderr
	}
	if code, stderr := reply(); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	sent := sends.sent()[0]
	if !slices.Equal(sent.To, []string{"desk@sender.example"}) || sent.From != "bo@acme.root.example" || sent.Subject != "Re: "+testUrMailHostileShown ||
		!strings.HasPrefix(sent.Text, "Thanks\n\nOn ") || !strings.Contains(sent.Text, "\n> Hello Bo\n") || !strings.HasSuffix(sent.Text, "\n>> before\n") ||
		strings.IndexFunc(sent.Text, func(r rune) bool { return r != '\n' && urSearchUnsafeRune(r) }) != -1 {
		t.Errorf("sent %+v", sent)
	}
	if !strings.Contains(terminal.tty.written.String(), "desk@sender.example") {
		t.Errorf("the question %q", terminal.tty.written.String())
	}
	// an answer to a message the person sent goes on to whom they sent it, and "Re:" is written once
	client.inbox.read.Labels, client.inbox.read.Subject = []string{sidecar.MailLabelSent}, "re: Ferry times"
	if code, stderr := reply("--from=desk@acme.root.example"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if sent := sends.sent()[1]; !slices.Equal(sent.To, []string{"bo@acme.root.example"}) || sent.From != "desk@acme.root.example" || sent.Subject != "re: Ferry times" {
		t.Errorf("sent %+v", sent)
	}
	client.inbox.read.Labels = nil
	for _, refused := range []struct {
		change func(read *sidecar.MailInboxRead)
		err    error
	}{
		{change: func(read *sidecar.MailInboxRead) { read.ReplyFrom = "" }, err: errUrMailNoReplyFrom},
		{change: func(read *sidecar.MailInboxRead) { read.Headers, read.From = nil, "nobody" }, err: errUrMailNoSender},
		{change: func(read *sidecar.MailInboxRead) {
			read.Headers = []*sidecar.MailInboxHeader{{Name: "Reply-To", Value: "\"ada\u202e\"@sender.example"}}
		}, err: errUrMailAddressHidden},
	} {
		before := *client.inbox.read
		refused.change(client.inbox.read)
		if code, stderr := reply(); code != urExitFailed || !strings.Contains(stderr, refused.err.Error()) {
			t.Errorf("%v: exit %d, %q", refused.err, code, stderr)
		}
		*client.inbox.read = before
	}
	client.inbox.read.BurnerLabel, client.inbox.read.ReplyFrom = "otter-4821", "shop@otter-4821.acme.root.example"
	if code, stderr := reply("--from=desk@acme.root.example"); code != urExitFailed || !strings.Contains(stderr, errUrMailCategory.Error()) {
		t.Errorf("a category's from another address: exit %d, %q", code, stderr)
	}
	if code, stderr := reply(); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(sends.sent()) != 3 {
		t.Fatalf("%d answers went out", len(sends.sent()))
	}
	if sent := sends.sent()[2]; !sent.Category || sent.From != "shop@otter-4821.acme.root.example" || sends.sent()[0].Category {
		t.Errorf("a category's answer is %+v", sent)
	}
}

// The question says that an answer goes elsewhere than to its sender, naming both, and says nothing where it doesn't.
func TestUrMailReplySaysWhoAsksForTheAnswer(t *testing.T) {
	const ask = "send this to "
	cases := []struct {
		from    string
		replyTo string
		labels  []string
		notice  string
	}{
		{from: "Ada <ada@sender.example>", replyTo: "Ada <desk@other.example>", notice: "The sender is ada@sender.example, but asks for answers at desk@other.example.\n"},
		{
			from: "ada@sender.example", replyTo: "ada@sender.example, desk@other.example",
			notice: "The sender is ada@sender.example, but asks for answers at ada@sender.example, desk@other.example.\n",
		},
		{from: testUrMailHostile + " <ada@sender.example>", replyTo: "desk@other.example", notice: "The sender's address can't be read, and answers go to desk@other.example.\n"},
		{from: "Ada <ada@sender.example>", replyTo: "ADA@sender.example"},
		{from: "Ada <ada@sender.example>"},
		{from: "Bo <bo@acme.root.example>", replyTo: "desk@other.example", labels: []string{sidecar.MailLabelSent}},
	}
	sends := &testUrMailSends{outcomes: []string{"queued"}}
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, sends.methods(), slices.Repeat([]string{"n"}, len(cases))...)
	for i, testCase := range cases {
		client.inbox.read.From, client.inbox.read.Labels = testCase.from, testCase.labels
		client.inbox.read.Headers = []*sidecar.MailInboxHeader{{Name: "From", Value: testCase.from}, {Name: "To", Value: "eve@third.example"}}
		if testCase.replyTo != "" {
			client.inbox.read.Headers = append(client.inbox.read.Headers, &sidecar.MailInboxHeader{Name: "Reply-To", Value: testCase.replyTo})
		}
		cli.stdin = strings.NewReader("Thanks\n")
		before := terminal.tty.written.Len()
		if code := testUrRun(cli, "mail", "reply", client.inbox.read.Id); code != urExitOk {
			_, stderr := terminal.output()
			t.Fatalf("%d: exit %d, %q", i, code, stderr)
		}
		question := terminal.tty.written.String()[before:]
		if notice, _, asked := strings.Cut(question, ask); !asked || notice != testCase.notice {
			t.Errorf("%d: the question %q", i, question)
		}
	}
	if len(sends.sent()) != 0 {
		t.Errorf("%d answers went out without a yes", len(sends.sent()))
	}
}

// An answer names the message it answers and those before it, so that it lands in the same conversation. Of a long one
// the first and the last go along, and an id that no header may carry doesn't.
func TestUrMailReplyJoinsTheConversation(t *testing.T) {
	long, kept := []string{}, []string{"m0@sender.example"}
	for i := range 25 {
		long = append(long, fmt.Sprintf("<m%d@sender.example>", i))
		if 5 < i {
			kept = append(kept, fmt.Sprintf("m%d@sender.example", i))
		}
	}
	cases := []struct {
		name       string
		headers    map[string]string
		inReplyTo  string
		references []string
	}{
		{name: "the first message", headers: map[string]string{"Message-ID": "<b@sender.example>"}, inReplyTo: "b@sender.example"},
		{
			name: "a later one", headers: map[string]string{"Message-ID": "<c@sender.example>", "In-Reply-To": "<b@sender.example>", "References": "<a@sender.example> <b@sender.example>"},
			inReplyTo: "c@sender.example", references: []string{"a@sender.example", "b@sender.example"},
		},
		{
			name: "one with no References", headers: map[string]string{"Message-ID": "<c@sender.example>", "In-Reply-To": "<b@sender.example>"},
			inReplyTo: "c@sender.example", references: []string{"b@sender.example"},
		},
		{name: "a long one", headers: map[string]string{"Message-ID": "<last@sender.example>", "References": strings.Join(long, " ")}, inReplyTo: "last@sender.example", references: kept},
		{
			name: "ids no header may carry", headers: map[string]string{
				"Message-ID": "<c@sender.example>", "References": "<a@sender.example> <caf\u00e9@sender.example> <nowhere> <" + strings.Repeat("x", 256) + "@sender.example> <a@sender.example> <c@sender.example> <cut@sender",
			}, inReplyTo: "c@sender.example", references: []string{"a@sender.example"},
		},
		{name: "a message with no id", headers: map[string]string{"References": "<a@sender.example>"}},
	}
	sends := &testUrMailSends{outcomes: []string{"queued"}}
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, sends.methods(), slices.Repeat([]string{"y"}, len(cases))...)
	headers := client.inbox.read.Headers
	for i, testCase := range cases {
		client.inbox.read.Headers = slices.Clone(headers)
		for name, value := range testCase.headers {
			client.inbox.read.Headers = append(client.inbox.read.Headers, &sidecar.MailInboxHeader{Name: name, Value: value})
		}
		cli.stdin = strings.NewReader("Thanks\n")
		if code := testUrRun(cli, "mail", "reply", client.inbox.read.Id); code != urExitOk {
			_, stderr := terminal.output()
			t.Fatalf("%s: exit %d, %q", testCase.name, code, stderr)
		}
		if sent := sends.sent()[i]; sent.InReplyTo != testCase.inReplyTo || !slices.Equal(sent.References, testCase.references) {
			t.Errorf("%s: answers %q after %v", testCase.name, sent.InReplyTo, sent.References)
		}
	}
}

// Deleting puts exactly the named messages in Trash, undoing takes them out, and with no terminal nothing changes.
func TestUrMailDeleteAndUndo(t *testing.T) {
	client := newTestUrMailTerminalClient()
	cli, _ := startTestUrMailTerminal(t, client, nil)
	first, second := testUrMailInboxMessage(1, "").Id, testUrMailInboxMessage(2, "").Id
	openTty := cli.openTty
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	if code := testUrRun(cli, "mail", "delete", first); code != urExitFailed || len(client.inbox.flags) != 0 {
		t.Fatalf("with no terminal: exit %d, %d changes", code, len(client.inbox.flags))
	}
	cli.openTty = openTty
	for i, args := range [][]string{{"mail", "delete", first, second}, {"mail", "delete", first, second, "--undo"}} {
		if code := testUrRun(cli, args...); code != urExitOk {
			t.Fatalf("%v: exit %d", args, code)
		}
		flags, refs := client.inbox.flags[i], client.inbox.flagRefs[i]
		if flags.Trash == nil || *flags.Trash != (i == 0) || flags.Seen != nil || flags.Archive != nil || len(refs) != 2 ||
			refs[0].String() != first || refs[1].String() != second {
			t.Errorf("%v changed %+v of %v", args, flags, refs)
		}
	}
}

// A yes blocks the sender the question named, step for step as the apps do, and unblock takes the address back. A no
// starts nothing.
func TestUrMailBlocksTheSenderShown(t *testing.T) {
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, nil, "n", "y", "y")
	id := client.inbox.read.Id
	if code := testUrRun(cli, "mail", "block", id); code != urExitOk || !slices.Equal(client.took(), []string{"preview_sender"}) {
		t.Fatalf("a no: exit %d, %v", code, client.took())
	}
	if question := terminal.tty.written.String(); !strings.Contains(question, "ada@sender.example") || strings.ContainsRune(question, '\x1b') {
		t.Errorf("the question %q", question)
	}
	if code := testUrRun(cli, "mail", "block", id, "--unsubscribe"); code != urExitFailed || client.open {
		t.Errorf("a message with no way to unsubscribe: exit %d", code)
	}
	client.card.Unsubscribe = "post"
	client.actions = nil
	if code := testUrRun(cli, "mail", "block", id, "--unsubscribe"); code != urExitOk ||
		!slices.Equal(client.took(), []string{"preview_sender", "sender", "decide unsubscribe_block", "batch", "finish_reviewed"}) {
		t.Fatalf("a yes: exit %d, %v", code, client.took())
	}
	terminal.output()
	for i, code := range []int{urExitOk, urExitFailed} {
		if got := testUrRun(cli, "mail", "unblock", "ADA@sender.example"); got != code || client.entries[0].State != "unblocked" {
			t.Errorf("unblock %d: exit %d, %s", i, got, client.entries[0].State)
		}
	}
}

// A card that changed between the question and the answer blocks nobody and leaves no review open, which would keep the
// next one from starting. An error from a block that was saved is no failure.
func TestUrMailBlockHoldsToTheCardShown(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.changes = true
	cli, terminal := startTestUrMailTerminal(t, client, nil, "y", "y")
	id := client.inbox.read.Id
	if code := testUrRun(cli, "mail", "block", id); code != urExitFailed || client.open || len(client.entries) != 0 {
		t.Fatalf("a changed card: exit %d, open %v, %d decided", code, client.open, len(client.entries))
	}
	if _, stderr := terminal.output(); !strings.Contains(stderr, errUrMailBlockChanged.Error()) {
		t.Errorf("a changed card: %q", stderr)
	}
	client.changes, client.finishErr, client.card.Decision = false, errors.New("the receiver is away"), ""
	if code := testUrRun(cli, "mail", "block", id); code != urExitOk || client.open || len(client.entries) != 1 {
		_, stderr := terminal.output()
		t.Errorf("a block saved before its error: exit %d, open %v, %d decided, %q", code, client.open, len(client.entries), stderr)
	}
}
