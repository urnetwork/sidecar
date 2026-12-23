// The Burner methods against a fake daemon (daemon_mail.go, cmd_id.go's groups): coverage and people answer any
// control call; the daemon has no method of the vault, and says so to whoever asks for one of the old names; and
// id.group_rm is a Confirm method that ur id group-rm reaches only after a yes on the terminal. The inbox methods:
// mail.list and mail.read taint the caller's runs, by the pid the system reports, before outside mail goes out, and
// answer none to a caller whose process is not known or whose taint fails; mail.unread is a plain read; and mail.flags
// requires confirmation and a caller outside the Harness, then names each message by its id and reaches the core.
// The member's private inbox settings can only be read or changed over confirmed control.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A MailClient with the Burner calls, as a test sets it: what each answers, and the calls it took.
type testUrMailAppClient struct {
	testUrMailClient
	appLock  sync.Mutex
	people   []*sidecar.MailPerson
	groups   []*sidecar.MailGroup
	removals []string
	calls    int
}

func (self *testUrMailAppClient) took() {
	self.appLock.Lock()
	defer self.appLock.Unlock()
	self.calls += 1
}

func (self *testUrMailAppClient) callCount() int {
	self.appLock.Lock()
	defer self.appLock.Unlock()
	return self.calls
}

func (self *testUrMailAppClient) ReceiverCoverage(ctx context.Context) (sidecar.MailCoverage, error) {
	self.took()
	return sidecar.MailCoverageForegroundOnly, nil
}

func (self *testUrMailAppClient) People(ctx context.Context) ([]*sidecar.MailPerson, error) {
	self.took()
	return self.people, nil
}

func (self *testUrMailAppClient) Groups(ctx context.Context) ([]*sidecar.MailGroup, error) {
	self.took()
	return self.groups, nil
}

func (self *testUrMailAppClient) RemoveGroupMember(ctx context.Context, group string, memberId sidecar.Id) error {
	self.took()
	self.appLock.Lock()
	defer self.appLock.Unlock()
	self.removals = append(self.removals, group+" "+memberId.String())
	return nil
}

// A daemon target whose network's mail has the Burner calls.
type testUrMailAppTarget struct {
	testUrDaemonTarget
	client *testUrMailAppClient
}

func (self *testUrMailAppTarget) mailClient(network string) (urMailClient, error) {
	return self.client, nil
}

// A client of one person and one group.
func newTestUrMailAppClient() *testUrMailAppClient {
	return &testUrMailAppClient{
		people: []*sidecar.MailPerson{{MemberId: sidecar.Id{0x41}, Role: bridge.MemberRole_MEMBER_ROLE_OWNER, Me: true, Addresses: []string{"bo@acme.root.example"}}},
		groups: []*sidecar.MailGroup{{Address: "team@acme.root.example", LocalPart: "team", RepoId: sidecar.Id{0x51}, MemberIds: []sidecar.Id{{0x41}}, Known: true, Manages: true}},
	}
}

// A control session on daemon.
func dialTestUrMailDaemon(t *testing.T, daemon *testUrDaemon, mode string) *sidecar.DaemonClient {
	t.Helper()
	client, err := sidecar.DialDaemon(context.Background(), daemon.socketPath, &sidecar.DaemonHello{Mode: mode, Version: sidecar.Version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// The vault's methods are closed: every session gets the sentence, confirmed or not, and nothing reaches the mail.
func TestUrMailVaultMethodsAreClosed(t *testing.T) {
	target := &testUrMailAppTarget{client: newTestUrMailAppClient()}
	daemon := startTestControlDaemon(t, target, nil)
	for _, mode := range []string{sidecar.DaemonModeControl, sidecar.DaemonModeHook} {
		session := dialTestUrMailDaemon(t, daemon, mode)
		for _, name := range urMailClosedMethods {
			for _, confirmed := range []bool{false, true} {
				raw := json.RawMessage{}
				var refusal *sidecar.DaemonRpcError
				err := session.Call(context.Background(), name, map[string]any{"entry_id": sidecar.Id{0x31}}, confirmed, &raw)
				if !errors.As(err, &refusal) || refusal.Code != sidecar.DaemonRpcFailedPrecondition || refusal.Message != urMailClosedSentence || len(raw) != 0 {
					t.Errorf("%s of a %s session, confirmed %t: %v %s", name, mode, confirmed, err, raw)
				}
			}
		}
	}
	if count := target.client.callCount(); count != 0 {
		t.Errorf("a closed method reached the client %d times", count)
	}
}

// No method ur daemon registers reads or changes a saved login: none has a closed name or one under mail.vault., and no
// code outside the vault's own files, from which every method is made, calls what opens it.
func TestUrDaemonHasNoVaultMethod(t *testing.T) {
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {})
	// the bridge's, the discovery's and the tun's methods are registered where the daemon has bridges alone
	bridges := newUrBridgeDaemon(t.Context(), &urBridgeDaemonArgs{Log: sidecar.NewNoopLogger()})
	names := []string{}
	for _, method := range urDaemonMethods("default", &urDaemonNetwork{daemon: started.daemon, bridges: bridges}, osKeyStoreKeyFile, nil) {
		names = append(names, method.Name)
		if slices.Contains(urMailClosedMethods, method.Name) || strings.HasPrefix(method.Name, "mail.vault.") {
			t.Errorf("ur daemon registers %s", method.Name)
		}
	}
	slices.Sort(names)
	t.Logf("%d methods: %s", len(names), strings.Join(names, " "))
	if !slices.Contains(names, urMethodMailList) || !slices.Contains(names, urMethodBurnerCreate) {
		t.Fatal("the mail methods are not among those registered, so this test holds nothing")
	}

	opens := []string{
		"CreatePasskey", "DeleteVaultEntry", "OneTimeCodes", "PasskeyAssertion", "PutVaultEntry", "UpdateVaultEntry", "UsedAt",
		"VaultEntries", "VaultEntry",
	}
	client := reflect.TypeFor[*sidecar.MailClient]()
	for _, name := range opens {
		if _, ok := client.MethodByName(name); !ok {
			t.Errorf("MailClient has no %s any more: name what replaced it", name)
		}
	}
	own := []string{"mail_burner.go", "mail_client_apps.go", "mail_codes.go", "mail_passkey.go", "mail_vault.go"}
	set, read := token.NewFileSet(), 0
	for _, pattern := range []string{"*.go", "../*.go", "../mcp/*.go"} {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") || slices.Contains(own, filepath.Base(path)) {
				continue
			}
			file, err := parser.ParseFile(set, path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			read += 1
			ast.Inspect(file, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok {
					if selector, ok := call.Fun.(*ast.SelectorExpr); ok && slices.Contains(opens, selector.Sel.Name) {
						t.Errorf("%s calls %s, which opens the vault", set.Position(call.Pos()), selector.Sel.Name)
					}
				}
				return true
			})
		}
	}
	if read < 100 {
		t.Errorf("%d files read", read)
	}
}

// coverage and people are plain reads: coverage with its copy, people with ids, roles and addresses.
func TestUrMailCoverageAndPeopleAreReads(t *testing.T) {
	target := &testUrMailAppTarget{client: newTestUrMailAppClient()}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	ctx := context.Background()
	coverage := &urMailCoverageReply{}
	if err := control.Call(ctx, urMethodMailCoverage, nil, false, coverage); err != nil {
		t.Fatal(err)
	}
	if coverage.Coverage != string(sidecar.MailCoverageForegroundOnly) || coverage.Copy != sidecar.MailIndexerPrompt {
		t.Errorf("coverage %+v", coverage)
	}
	people := &urMailPeopleReply{}
	if err := control.Call(ctx, urMethodMailPeople, map[string]any{"network": "acme"}, false, people); err != nil {
		t.Fatal(err)
	}
	if len(people.People) != 1 || *people.People[0].MemberId != (sidecar.Id{0x41}) || people.People[0].Role != "owner" ||
		!people.People[0].Me || len(people.People[0].Addresses) != 1 {
		t.Errorf("people %+v", people.People)
	}
	// params are read strictly
	if err := control.Call(ctx, urMethodMailCoverage, map[string]any{"shadow": true}, false, &json.RawMessage{}); err == nil {
		t.Error("coverage took a field it does not know")
	}
	// a daemon whose mail predates the calls says so
	plain := &testUrMailTarget{client: &testUrMailClient{}}
	plainDaemon := startTestControlDaemon(t, plain, nil)
	if err := dialTestUrMailDaemon(t, plainDaemon, sidecar.DaemonModeControl).Call(ctx, urMethodMailCoverage, nil, false, &json.RawMessage{}); err == nil ||
		!strings.Contains(err.Error(), errUrMailAppUnsupported.Error()) {
		t.Errorf("a mail with no Burner calls: %v", err)
	}
}

// id.groups lists each group with its members and whether this device manages it; group-rm runs only after a yes on
// the terminal, through a Confirm method no unconfirmed call reaches.
func TestUrIdGroupsAndGroupRemove(t *testing.T) {
	target := &testUrMailAppTarget{client: newTestUrMailAppClient()}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	ctx := context.Background()
	groups := &urIdGroupsReply{}
	if err := control.Call(ctx, urMethodIdGroups, nil, false, groups); err != nil {
		t.Fatal(err)
	}
	if len(groups.Groups) != 1 || groups.Groups[0].Address != "team@acme.root.example" || *groups.Groups[0].RepoId != (sidecar.Id{0x51}) ||
		len(groups.Groups[0].MemberIds) != 1 || !groups.Groups[0].Known || !groups.Groups[0].Manages {
		t.Fatalf("groups %+v", groups.Groups)
	}
	member := sidecar.Id{0x41}
	var refusal *sidecar.DaemonRpcError
	if err := control.Call(ctx, urMethodIdGroupRemove, map[string]any{"name": "team", "member_id": member}, false, &json.RawMessage{}); !errors.As(err, &refusal) ||
		refusal.Code != sidecar.DaemonRpcConfirmationRequired || len(target.client.removals) != 0 {
		t.Fatalf("an unconfirmed group-rm: %v", err)
	}

	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(ctx, []string{"ur", "id", "group-rm", "team", member.String()}); code != urExitOk || len(target.client.removals) != 0 {
		t.Fatalf("a no removed a member: exit %d", code)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(ctx, []string{"ur", "id", "group-rm", "team", member.String()}); code != urExitOk ||
		strings.Join(target.client.removals, ",") != "team "+member.String() || !strings.Contains(stdout.String(), "is out of the group team") {
		t.Fatalf("group-rm: exit %d, %v: %s", code, target.client.removals, stdout.String())
	}
	// a daemon whose mail predates the calls says so
	plain := &testUrMailTarget{client: &testUrMailClient{}}
	plainDaemon := startTestControlDaemon(t, plain, nil)
	if err := dialTestUrMailDaemon(t, plainDaemon, sidecar.DaemonModeControl).Call(ctx, urMethodIdGroups, nil, false, &json.RawMessage{}); err == nil {
		t.Error("a mail with no groups listed some")
	}
}

// burner.create's reply names the burner's label and its vault entry, which a remote-mode app's Burner reads.
func TestUrBurnerCreateNamesItsLabelAndEntry(t *testing.T) {
	target := &testUrBurnerTarget{client: &testUrBurnerClient{paused: map[string]bool{}}}
	daemon := startTestControlDaemon(t, target, nil)
	reply := &urBurnerReply{}
	if err := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl).Call(context.Background(), urMethodBurnerCreate, map[string]any{"site": "shop.example.org"}, false, reply); err != nil {
		t.Fatal(err)
	}
	if reply.Address != "example@otter-4821.acme.root.example" || reply.Label != "otter-4821" || reply.EntryId == nil || *reply.EntryId != (sidecar.Id{0x61}) {
		t.Errorf("burner.create answered %+v", reply)
	}
}

// id.group_create names the group by the display name an app gives, and by its own name where none is given, as ur id
// group-create gives none.
func TestUrIdGroupCreateTakesADisplayName(t *testing.T) {
	target := &testUrMailTarget{client: &testUrMailClient{}}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	ctx := context.Background()
	if err := control.Call(ctx, urMethodIdGroupCreate, map[string]any{"name": "cabin", "display_name": "Cabin trip"}, true, &json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	if err := control.Call(ctx, urMethodIdGroupCreate, map[string]any{"name": "family"}, true, &json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(target.client.groups, ",") != "cabin,family" || strings.Join(target.client.displayNames, ",") != "Cabin trip,family" {
		t.Errorf("groups %v named %v", target.client.groups, target.client.displayNames)
	}
}

// A MailClient with the inbox calls, as a test sets it: what each answers, and what it was asked.
type testUrMailInboxClient struct {
	testUrMailClient
	inboxLock         sync.Mutex
	page              *sidecar.MailInboxPage
	read              *sidecar.MailInboxRead
	unread            *sidecar.MailInboxUnread
	selections        []*sidecar.MailInboxSelect
	lists             []*sidecar.MailListArgs
	reads             []sidecar.MailMessageRef
	flagRefs          [][]sidecar.MailMessageRef
	flags             []*sidecar.MailInboxFlags
	preferences       map[string]*sidecar.MailInboxPreference
	preferenceReads   int
	preferenceUpdates []*sidecar.MailInboxPreferenceUpdate
}

func (self *testUrMailInboxClient) ListSelected(ctx context.Context, selection *sidecar.MailInboxSelect, args *sidecar.MailListArgs) (*sidecar.MailInboxPage, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.selections = append(self.selections, selection)
	self.lists = append(self.lists, args)
	return self.page, nil
}

func (self *testUrMailInboxClient) ReadMessage(ctx context.Context, ref sidecar.MailMessageRef) (*sidecar.MailInboxRead, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.reads = append(self.reads, ref)
	return self.read, nil
}

func (self *testUrMailInboxClient) Unread(ctx context.Context) (*sidecar.MailInboxUnread, error) {
	return self.unread, nil
}

func (self *testUrMailInboxClient) InboxSettings(ctx context.Context) (map[string]*sidecar.MailInboxPreference, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.preferenceReads += 1
	return self.preferences, nil
}

func (self *testUrMailInboxClient) SetInboxSettings(ctx context.Context, update *sidecar.MailInboxPreferenceUpdate) error {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.preferenceUpdates = append(self.preferenceUpdates, update)
	return nil
}

func (self *testUrMailInboxClient) SetMessageFlags(ctx context.Context, refs []sidecar.MailMessageRef, flags *sidecar.MailInboxFlags) (*sidecar.MailInboxFlagsResult, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.flagRefs = append(self.flagRefs, refs)
	self.flags = append(self.flags, flags)
	return &sidecar.MailInboxFlagsResult{Taught: 1}, nil
}

// The authenticated caller and destination handed to the fixture's flag client.
type testUrMailFlagCall struct {
	network string
	pid     int
}

// A daemon target whose network's mail has the inbox calls, and which records each taint it is asked.
type testUrMailInboxTarget struct {
	testUrDaemonTarget
	client   *testUrMailInboxClient
	taintErr error
	taints   []string
	pids     []int

	flagCallerErr error
	flagCalls     chan testUrMailFlagCall
}

func (self *testUrMailInboxTarget) mailClient(network string) (urMailClient, error) {
	return self.client, nil
}

// Records the peer and network the confirmed flag route presents to its host's ancestry selector.
func (self *testUrMailInboxTarget) mailFlagsClient(_ context.Context, network string, pid int) (urMailInboxClient, error) {
	if self.flagCalls != nil {
		self.flagCalls <- testUrMailFlagCall{network: network, pid: pid}
	}
	if self.flagCallerErr != nil {
		return nil, self.flagCallerErr
	}
	return self.client, nil
}

func (self *testUrMailInboxTarget) taintMailCaller(ctx context.Context, network string, pid int) error {
	self.taints = append(self.taints, network)
	self.pids = append(self.pids, pid)
	return self.taintErr
}

// A message of the test month as a list names it, from outside or a member's.
func testUrMailInboxMessage(n byte, trust sidecar.MailTrust) *sidecar.MailInboxMessage {
	ref := sidecar.MailMessageRef{Month: 202611, Id: sidecar.Id{0x4d, n}}
	return &sidecar.MailInboxMessage{
		Id: ref.String(), RepoId: sidecar.Id{0x51}, Address: "bo@acme.root.example", AddressKind: "id", From: "Ada <ada@sender.example>",
		Subject: "a synthetic subject", Labels: []string{}, Trust: string(trust), TlsLabel: "opportunistic", Code: "482913",
	}
}

// mail.list and mail.read taint the caller's runs by the pid the system reports before outside mail goes out, and a
// member's mail alone taints nothing; a failed taint answers nothing of the mail; the list's folder, selection, cursor
// and limit reach the core as sent, and a folder or cursor out of shape is refused before it.
func TestUrMailInboxReadsTaintTheCallerFirst(t *testing.T) {
	outside := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted)
	member := testUrMailInboxMessage(2, sidecar.MailTrustMember)
	client := &testUrMailInboxClient{
		page: &sidecar.MailInboxPage{Messages: []*sidecar.MailInboxMessage{member}},
		read: &sidecar.MailInboxRead{MailInboxMessage: *outside, Text: "a synthetic text", TlsStatement: "Opportunistic: a synthetic statement"},
	}
	target := &testUrMailInboxTarget{client: client}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	ctx := context.Background()

	page := &sidecar.MailInboxPage{}
	cursor := sidecar.MailListCursorText(&sidecar.MailListCursor{Time: 1794312000010, Id: sidecar.Id{0x4d, 9}})
	params := map[string]any{"network": "acme", "folder": "spam", "burner_labels": []string{"otter-4821"}, "cursor": cursor, "limit": 20}
	if err := control.Call(ctx, urMethodMailList, params, false, page); err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 || page.Messages[0].Id != member.Id || len(target.taints) != 0 {
		t.Fatalf("a member's page %+v, taints %v", page, target.taints)
	}
	args, selection := client.lists[0], client.selections[0]
	if args.Folder != sidecar.MailFolderSpam || args.Limit != 20 || args.After == nil || args.After.Id != (sidecar.Id{0x4d, 9}) ||
		len(selection.BurnerLabels) != 1 || selection.BurnerLabels[0] != "otter-4821" || selection.Inboxes || len(selection.Addresses) != 0 {
		t.Errorf("the list asked %+v of %+v", args, selection)
	}
	// the Archive folder by its word (QD-1477)
	if err := control.Call(ctx, urMethodMailList, map[string]any{"network": "acme", "folder": "archive"}, false, page); err != nil {
		t.Fatal(err)
	}
	if archive := client.lists[len(client.lists)-1]; archive.Folder != sidecar.MailFolderArchive || archive.Label != "" {
		t.Errorf("the archive list asked %+v", archive)
	}

	client.page = &sidecar.MailInboxPage{Messages: []*sidecar.MailInboxMessage{member, outside}}
	if err := control.Call(ctx, urMethodMailList, map[string]any{"network": "acme", "inboxes": true}, false, page); err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 2 || len(target.taints) != 1 || target.taints[0] != "acme" || target.pids[0] != os.Getpid() {
		t.Fatalf("an outside page %d messages, taints %v by %v", len(page.Messages), target.taints, target.pids)
	}
	read := &urMailReadReply{}
	if err := control.Call(ctx, urMethodMailRead, map[string]any{"id": outside.Id}, false, read); err != nil {
		t.Fatal(err)
	}
	if read.Message == nil || read.Message.Text != "a synthetic text" || read.Message.Code != "482913" || len(target.taints) != 2 ||
		len(client.reads) != 1 || client.reads[0].String() != outside.Id {
		t.Fatalf("the read %+v, taints %v, reads %v", read.Message, target.taints, client.reads)
	}

	// a taint that fails answers nothing of the mail
	target.taintErr = errors.New("the run store is away")
	for _, call := range []struct {
		method string
		params map[string]any
	}{{method: urMethodMailList}, {method: urMethodMailRead, params: map[string]any{"id": outside.Id}}} {
		raw := json.RawMessage{}
		if err := control.Call(ctx, call.method, call.params, false, &raw); err == nil || strings.Contains(string(raw), "a synthetic") {
			t.Errorf("%s with its taint failing answered %s, %v", call.method, raw, err)
		}
	}
	for _, params := range []map[string]any{
		{"folder": "archived"}, {"folder": "label"}, {"cursor": "not a cursor"}, {"limit": -1}, {"shadow": true},
	} {
		if err := control.Call(ctx, urMethodMailList, params, false, &json.RawMessage{}); err == nil {
			t.Errorf("a list of %v answered", params)
		}
	}
	if err := control.Call(ctx, urMethodMailRead, map[string]any{"id": "not an id"}, false, &json.RawMessage{}); err == nil || len(client.reads) != 2 {
		t.Errorf("a read of no id: %v, %d reads", err, len(client.reads))
	}
}

// A caller whose process the system did not report gets no outside mail, from a list or a read.
func TestUrMailInboxAnswersNoOutsideMailToAnUnknownCaller(t *testing.T) {
	outside := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted)
	client := &testUrMailInboxClient{
		page: &sidecar.MailInboxPage{Messages: []*sidecar.MailInboxMessage{outside}},
		read: &sidecar.MailInboxRead{MailInboxMessage: *outside},
	}
	target := &testUrMailInboxTarget{client: client}
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urMailInboxMethods(target) {
		methods[method.Name] = method
	}
	for _, call := range []*sidecar.DaemonCall{
		{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}},
		{},
	} {
		if _, err := methods[urMethodMailList].Handler(context.Background(), call); !errors.Is(err, errUrMailCallerUnread) {
			t.Errorf("a list to an unknown caller: %v", err)
		}
		readCall := *call
		readCall.Params = json.RawMessage(`{"id":"` + outside.Id + `"}`)
		if _, err := methods[urMethodMailRead].Handler(context.Background(), &readCall); !errors.Is(err, errUrMailCallerUnread) {
			t.Errorf("a read to an unknown caller: %v", err)
		}
	}
	if len(target.taints) != 0 {
		t.Errorf("an unknown caller was tainted by %v", target.pids)
	}
}

// mail.flags refuses an unconfirmed call and a hook session, reaching nothing; a confirmed one names each message by
// its id and reaches the core with exactly what changes; an id out of shape is refused before the core. mail.unread
// answers any control call.
func TestUrMailFlagsTakeOnlyAConfirmedCall(t *testing.T) {
	client := &testUrMailInboxClient{unread: &sidecar.MailInboxUnread{Inboxes: 3, Complete: true, Addresses: []*sidecar.MailInboxUnreadAddress{{Address: "bo@acme.root.example", Kind: "id", Unread: 3}}}}
	target := &testUrMailInboxTarget{client: client, flagCalls: make(chan testUrMailFlagCall, 8)}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	hook := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeHook)
	ctx := context.Background()
	first, second := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted).Id, testUrMailInboxMessage(2, sidecar.MailTrustUntrusted).Id
	params := map[string]any{"network": "acme", "ids": []string{first, second}, "seen": true, "verdict": sidecar.MailInboxVerdictNotSpam}
	for name, session := range map[string]*sidecar.DaemonClient{"unconfirmed": control, "hook": hook} {
		var refusal *sidecar.DaemonRpcError
		if err := session.Call(ctx, urMethodMailFlags, params, name == "hook", &json.RawMessage{}); !errors.As(err, &refusal) ||
			refusal.Code != sidecar.DaemonRpcConfirmationRequired {
			t.Errorf("%s mail.flags answered %v", name, err)
		}
	}
	if len(client.flags) != 0 || len(target.flagCalls) != 0 {
		t.Fatalf("a refused mail.flags reached the ancestry check %d times and core %d times", len(target.flagCalls), len(client.flags))
	}
	result := &sidecar.MailInboxFlagsResult{}
	if err := control.Call(ctx, urMethodMailFlags, params, true, result); err != nil {
		t.Fatal(err)
	}
	if len(client.flags) != 1 || result.Taught != 1 || len(target.flagCalls) != 1 {
		t.Fatalf("the confirmed mail.flags checked the caller %d times, reached the core %d times, answered %+v",
			len(target.flagCalls), len(client.flags), result)
	}
	if checked := <-target.flagCalls; checked.network != "acme" || checked.pid != os.Getpid() {
		t.Fatalf("mail.flags checked the wrong caller or network: %+v", checked)
	}
	flags, refs := client.flags[0], client.flagRefs[0]
	if flags.Seen == nil || !*flags.Seen || flags.Flagged != nil || flags.Trash != nil || flags.Verdict != sidecar.MailInboxVerdictNotSpam ||
		len(refs) != 2 || refs[0].String() != first || refs[1].String() != second {
		t.Errorf("the change %+v of %v", flags, refs)
	}
	if err := control.Call(ctx, urMethodMailFlags, map[string]any{"ids": []string{"202611"}, "seen": true}, true, &json.RawMessage{}); err == nil || len(client.flags) != 1 || len(target.flagCalls) != 0 {
		t.Errorf("an id out of shape: %v", err)
	}
	unread := &sidecar.MailInboxUnread{}
	if err := control.Call(ctx, urMethodMailUnread, nil, false, unread); err != nil {
		t.Fatal(err)
	}
	if unread.Inboxes != 3 || !unread.Complete || len(unread.Addresses) != 1 || len(target.taints) != 0 {
		t.Errorf("unread %+v, taints %v", unread, target.taints)
	}
	// the archive label, set and cleared, reaches the core as sent (QD-1477)
	for _, archive := range []bool{true, false} {
		if err := control.Call(ctx, urMethodMailFlags, map[string]any{"ids": []string{first}, "archive": archive}, true, &json.RawMessage{}); err != nil {
			t.Fatal(err)
		}
		if change := client.flags[len(client.flags)-1]; change.Archive == nil || *change.Archive != archive || change.Seen != nil || change.Trash != nil {
			t.Errorf("the archive change %v reached the core as %+v", archive, change)
		}
	}
	for _, method := range urMailInboxMethods(target) {
		if method.Confirm != (method.Name == urMethodMailFlags) {
			t.Errorf("%s Confirm %v", method.Name, method.Confirm)
		}
	}
	// a daemon whose mail predates the calls says so
	plain := &testUrMailTarget{client: &testUrMailClient{}}
	plainDaemon := startTestControlDaemon(t, plain, nil)
	if err := dialTestUrMailDaemon(t, plainDaemon, sidecar.DaemonModeControl).Call(ctx, urMethodMailUnread, nil, false, &json.RawMessage{}); err == nil ||
		!strings.Contains(err.Error(), errUrMailInboxUnsupported.Error()) {
		t.Errorf("a mail with no inbox calls: %v", err)
	}
}

// The confirmed handler asks the owning target before it writes and refuses a call whose peer is unknown.
func TestUrMailFlagsRequirePersonAncestry(t *testing.T) {
	client := &testUrMailInboxClient{}
	target := &testUrMailInboxTarget{client: client, flagCallerErr: errUrMailFlagsPersonOnly, flagCalls: make(chan testUrMailFlagCall, 4)}
	var flags *sidecar.DaemonMethod
	for _, method := range urMailInboxMethods(target) {
		if method.Name == urMethodMailFlags {
			flags = method
			break
		}
	}
	if flags == nil || !flags.Confirm {
		t.Fatal("the confirmed Mail flags method is missing")
	}
	ref := testUrMailInboxMessage(1, sidecar.MailTrustMember).Id
	params, err := json.Marshal(map[string]any{"network": "acme", "ids": []string{ref}, "seen": true})
	if err != nil {
		t.Fatal(err)
	}
	call := &sidecar.DaemonCall{Params: params, Confirmed: true,
		Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}}
	if reply, err := flags.Handler(t.Context(), call); reply != nil || !errors.Is(err, errUrMailFlagsPersonOnly) ||
		len(target.flagCalls) != 0 || len(client.flags) != 0 {
		t.Fatalf("an unidentifiable caller reached the flag target: %v, %v", reply, err)
	}

	call.Hello.PeerPid = int64(os.Getpid())
	if reply, err := flags.Handler(t.Context(), call); reply != nil || !errors.Is(err, errUrMailFlagsPersonOnly) ||
		len(target.flagCalls) != 1 || len(client.flags) != 0 {
		t.Fatalf("a caller refused by ancestry reached the flag writer: %v, %v", reply, err)
	}
	if checked := <-target.flagCalls; checked.network != "acme" || checked.pid != os.Getpid() {
		t.Fatalf("mail.flags checked the wrong refused caller or network: %+v", checked)
	}
}

// A run on any hosted network prevents the same caller from flagging the selected network's mail.
func TestUrMailFlagsCheckAllHostedRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	// The established fixture enrolls both devices through its in-process API and platform. There is no live mailbox.
	world := sidecartest.NewNet(ctx, nil)
	t.Cleanup(world.Close)
	selected, err := world.AddSidecarIn("flag-destination", sidecar.Id{0x42}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := world.AddSidecarIn("other-run", sidecar.Id{0x43}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// AddSidecar supplies the real daemon registry here. There is no listening socket.
	daemon := &sidecar.Daemon{}
	for _, device := range []*sidecartest.TestSidecar{selected, other} {
		if err := daemon.AddSidecar(device.NetworkId(), device.Sidecar()); err != nil {
			t.Fatal(err)
		}
	}
	target := &urDaemonNetwork{daemon: daemon}
	pid := os.Getpid()
	process, err := sidecar.SystemProcessTable().Process(pid)
	if err != nil || process == nil || !process.Identity.Known() {
		t.Fatalf("the fixture process identity could not be read: %v", err)
	}
	want, err := selected.Sidecar().Mail()
	if err != nil {
		t.Fatal(err)
	}
	if client, err := target.mailFlagsClient(ctx, selected.NetworkId().String(), pid); err != nil || client != want {
		t.Fatalf("the known person did not reach the selected Sidecar's Mail component: %v", err)
	}

	otherRuns, err := other.Sidecar().Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := otherRuns.Create(ctx, &sidecar.RunFile{
		RunId: sidecar.NewId(), Harness: "fixture", ProcessId: pid, ProcessStartMillis: process.Identity.StartMillis,
	}); err != nil {
		t.Fatal(err)
	}
	if selected.Sidecar().HarnessAncestor(ctx, pid) || !other.Sidecar().HarnessAncestor(ctx, pid) {
		t.Fatal("the recorded fixture run does not belong solely to the other network")
	}
	if client, err := target.mailFlagsClient(ctx, selected.NetworkId().String(), pid); client != nil || !errors.Is(err, errUrMailFlagsPersonOnly) {
		t.Fatalf("a run from another hosted network reached the selected Mail component: %v", err)
	}
}

// Private preference calls reach the core only with control confirmation and preserve false and omitted switches.
func TestUrMailInboxSettingsRequireConfirmedControl(t *testing.T) {
	address := "bo@acme.root.example"
	client := &testUrMailInboxClient{preferences: map[string]*sidecar.MailInboxPreference{
		address: {DisplayName: "Receipts", InAllInboxes: true},
	}}
	daemon := startTestControlDaemon(t, &testUrMailInboxTarget{client: client}, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	hook := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeHook)
	ctx := t.Context()
	read := map[string]any{"network": "acme"}
	update := map[string]any{"network": "acme", "address": address, "notify": false}
	for _, call := range []struct {
		method string
		params map[string]any
	}{
		{method: urMethodMailInboxSettings, params: read},
		{method: urMethodMailInboxSettingsSet, params: update},
	} {
		for _, session := range []*sidecar.DaemonClient{control, hook} {
			var refusal *sidecar.DaemonRpcError
			err := session.Call(ctx, call.method, call.params, session == hook, &json.RawMessage{})
			if !errors.As(err, &refusal) || refusal.Code != sidecar.DaemonRpcConfirmationRequired {
				t.Fatalf("%s unapproved: %v", call.method, err)
			}
		}
	}
	if client.preferenceReads != 0 || len(client.preferenceUpdates) != 0 {
		t.Fatal("an unapproved call reached the core")
	}
	if err := control.Call(ctx, urMethodMailInboxSettingsSet,
		map[string]any{"address": address, "notify": false, "member_id": "another-member"}, true, &json.RawMessage{}); err == nil {
		t.Fatal("the setter accepted an unknown field")
	}
	var got map[string]*sidecar.MailInboxPreference
	if err := control.Call(ctx, urMethodMailInboxSettings, read, true, &got); err != nil {
		t.Fatal(err)
	}
	if client.preferenceReads != 1 || got[address] == nil || *got[address] != *client.preferences[address] {
		t.Fatalf("confirmed read: %+v", got)
	}
	if err := control.Call(ctx, urMethodMailInboxSettingsSet, update, true, &json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	if len(client.preferenceUpdates) != 1 {
		t.Fatalf("setter reached the core %d times", len(client.preferenceUpdates))
	}
	change := client.preferenceUpdates[0]
	if change.Address != address || change.Notify == nil || *change.Notify || change.DisplayName != nil || change.InAllInboxes != nil {
		t.Fatalf("confirmed update: %+v", change)
	}
}
