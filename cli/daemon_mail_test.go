// The Burner methods against a fake daemon (daemon_mail.go, cmd_id.go's groups): coverage and people answer any
// control call; every vault method and mail.codes refuse an unconfirmed call or a hook session and reach nothing, and
// answer a confirmed one with an entry's names and never a secret it holds; vault.put changes only what it names; and
// id.group_rm is a Confirm method that ur id group-rm reaches only after a yes on the terminal. The inbox methods:
// mail.list and mail.read taint the caller's runs, by the pid the system reports, before outside mail goes out, and
// answer none to a caller whose process is not known or whose taint fails; mail.unread is a plain read; and mail.flags
// requires confirmation and a caller outside the Harness, then names each message by its id and reaches the core.
// The member's private inbox settings can only be read or changed over confirmed control.

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A MailClient with the Burner calls, as a test sets it: what each answers, and the calls it took.
type testUrMailAppClient struct {
	testUrMailClient
	appLock  sync.Mutex
	entries  []*protocol.VaultEntry
	codes    []*sidecar.MailOneTimeCode
	people   []*sidecar.MailPerson
	groups   []*sidecar.MailGroup
	updates  []*sidecar.MailVaultEntryUpdate
	deleted  []sidecar.Id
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

func (self *testUrMailAppClient) VaultEntries(ctx context.Context) ([]*protocol.VaultEntry, error) {
	self.took()
	return self.entries, nil
}

func (self *testUrMailAppClient) VaultEntry(ctx context.Context, entryId sidecar.Id) (*protocol.VaultEntry, error) {
	self.took()
	for _, entry := range self.entries {
		if string(entry.GetEntryId()) == string(entryId.Bytes()) {
			return entry, nil
		}
	}
	return nil, sidecar.ErrMailVaultEntryAbsent
}

func (self *testUrMailAppClient) UpdateVaultEntry(ctx context.Context, update *sidecar.MailVaultEntryUpdate) (*protocol.VaultEntry, error) {
	self.took()
	self.appLock.Lock()
	defer self.appLock.Unlock()
	self.updates = append(self.updates, update)
	entry := &protocol.VaultEntry{EntryId: update.EntryId.Bytes(), State: protocol.VaultEntryState_VAULT_ENTRY_LIVE, Totp: update.Totp}
	if update.Title != nil {
		entry.Title = *update.Title
	}
	if update.Password != nil {
		entry.Password = *update.Password
	}
	if update.Notes != nil {
		entry.Notes = *update.Notes
	}
	return entry, nil
}

func (self *testUrMailAppClient) DeleteVaultEntry(ctx context.Context, entryId sidecar.Id) error {
	self.took()
	self.appLock.Lock()
	defer self.appLock.Unlock()
	self.deleted = append(self.deleted, entryId)
	return nil
}

func (self *testUrMailAppClient) UsedAt(ctx context.Context, entryId sidecar.Id) ([]*protocol.VaultUsedAt, error) {
	self.took()
	return []*protocol.VaultUsedAt{{RegistrableDomain: "shop.example", First: 10, Last: 20}}, nil
}

func (self *testUrMailAppClient) MailedOneTimeCodes(ctx context.Context, since time.Time) ([]*sidecar.MailOneTimeCode, error) {
	self.took()
	return self.codes, nil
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

// The synthetic TOTP secret a vault entry holds, which no reply may carry.
const testUrMailTotpSecret = "a synthetic totp secret"

// What a vault entry holds that leaves the daemon after the computer's unlock alone (owner decision 1102): its
// password, the one before, its notes, its one-time auth's secret and the code that makes now.
var testUrMailEntrySecrets = []string{"a synthetic password", "an earlier password", "a synthetic note", testUrMailTotpSecret, "418207"}

// A client holding one entry with a password, notes and a TOTP, and its code beside one from mail.
func newTestUrMailAppClient() *testUrMailAppClient {
	return &testUrMailAppClient{
		entries: []*protocol.VaultEntry{{
			EntryId: sidecar.Id{0x31}.Bytes(), Address: "shop@otter-4821.acme.root.example", Title: "shop.example",
			Password: "a synthetic password", PasswordHistory: []string{"an earlier password"}, Notes: "a synthetic note",
			Urls:    []string{"https://shop.example"},
			Totp:    &protocol.VaultTotp{Secret: []byte(testUrMailTotpSecret), Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, Digits: 6, Period: 30},
			Created: 1000, Updated: 2000, State: protocol.VaultEntryState_VAULT_ENTRY_LIVE,
		}},
		codes: []*sidecar.MailOneTimeCode{{
			Code: "418207", Source: sidecar.MailOneTimeCodeTotp, Address: "shop@otter-4821.acme.root.example", EntryId: sidecar.Id{0x31},
			Time: time.UnixMilli(1794312000000), Until: time.UnixMilli(1794312030000),
		}, {
			Code: "902144", Source: sidecar.MailOneTimeCodeMail, Address: "shop@otter-4821.acme.root.example", MessageId: sidecar.Id{0x71},
			Month: 202611, Time: time.UnixMilli(1794312001000),
		}},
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

// Every vault method and mail.codes refuse an unconfirmed control call and every hook call, reaching nothing. A
// confirmed control call, which any program of the same user can send, reads the entry's names and which secrets it
// holds, and mail's codes: never a password, notes, a one-time code of the vault's or the secret behind it.
func TestUrMailVaultMethodsTakeOnlyAConfirmedCall(t *testing.T) {
	target := &testUrMailAppTarget{client: newTestUrMailAppClient()}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	hook := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeHook)
	ctx := context.Background()
	entryParams := map[string]any{"entry_id": sidecar.Id{0x31}}
	calls := []struct {
		method string
		params any
	}{
		{method: urMethodMailVaultList},
		{method: urMethodMailVaultGet, params: entryParams},
		{method: urMethodMailVaultPut, params: map[string]any{"title": "a new title"}},
		{method: urMethodMailVaultRemove, params: entryParams},
		{method: urMethodMailVaultUsedAt, params: entryParams},
		{method: urMethodMailCodes},
	}
	for _, call := range calls {
		for name, session := range map[string]*sidecar.DaemonClient{"unconfirmed": control, "hook": hook} {
			var refusal *sidecar.DaemonRpcError
			err := session.Call(ctx, call.method, call.params, name == "hook", &json.RawMessage{})
			if !errors.As(err, &refusal) || refusal.Code != sidecar.DaemonRpcConfirmationRequired {
				t.Errorf("%s %s answered %v", name, call.method, err)
			}
		}
	}
	if count := target.client.callCount(); count != 0 {
		t.Fatalf("a refused call reached the client %d times", count)
	}
	for _, method := range urMailAppMethods(target) {
		switch method.Name {
		case urMethodMailCoverage, urMethodMailPeople:
			if method.Confirm {
				t.Errorf("%s asks a confirmation a read does not need", method.Name)
			}
		default:
			if !method.Confirm {
				t.Errorf("%s runs unconfirmed", method.Name)
			}
		}
	}

	for _, call := range calls {
		raw := json.RawMessage{}
		if err := control.Call(ctx, call.method, call.params, true, &raw); err != nil {
			t.Fatalf("a confirmed %s: %v", call.method, err)
		}
		for _, secret := range testUrMailEntrySecrets {
			if strings.Contains(string(raw), secret) || strings.Contains(string(raw), base64.StdEncoding.EncodeToString([]byte(secret))) {
				t.Errorf("%s's reply carries %q", call.method, secret)
			}
		}
	}
	listed := &urMailVaultListReply{}
	if err := control.Call(ctx, urMethodMailVaultList, nil, true, listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Entries) != 1 {
		t.Fatalf("%d entries", len(listed.Entries))
	}
	entry := listed.Entries[0]
	if entry.EntryId == nil || *entry.EntryId != (sidecar.Id{0x31}) || !entry.HasPassword || !entry.HasNotes ||
		!entry.HasTotp || entry.State != "live" || entry.CreatedMs != 1000 || entry.UpdatedMs != 2000 || len(entry.Urls) != 1 {
		t.Errorf("the entry %+v", entry)
	}
	codes := &urMailCodesReply{}
	if err := control.Call(ctx, urMethodMailCodes, map[string]any{"since_ms": 1}, true, codes); err != nil {
		t.Fatal(err)
	}
	if len(codes.Codes) != 1 || codes.Codes[0].Code != "902144" || codes.Codes[0].Source != "mail" || codes.Codes[0].TimeMs != 1794312001000 ||
		codes.Codes[0].MessageId == nil || *codes.Codes[0].MessageId != (sidecar.Id{0x71}) {
		t.Errorf("the codes %+v", codes.Codes)
	}
	usedAt := &urMailUsedAtReply{}
	if err := control.Call(ctx, urMethodMailVaultUsedAt, entryParams, true, usedAt); err != nil {
		t.Fatal(err)
	}
	if len(usedAt.UsedAt) != 1 || *usedAt.UsedAt[0] != (urMailUsedAt{RegistrableDomain: "shop.example", FirstMs: 10, LastMs: 20}) {
		t.Errorf("used at %+v", usedAt.UsedAt)
	}
	// an entry the vault does not hold is its refusal, and a call naming none is refused before the vault
	if err := control.Call(ctx, urMethodMailVaultGet, map[string]any{"entry_id": sidecar.Id{0x32}}, true, &json.RawMessage{}); err == nil ||
		!strings.Contains(err.Error(), sidecar.ErrMailVaultEntryAbsent.Error()) {
		t.Errorf("an absent entry: %v", err)
	}
	if err := control.Call(ctx, urMethodMailVaultRemove, nil, true, &json.RawMessage{}); err == nil {
		t.Error("a removal naming no entry answered done")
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

// vault.put names only what it changes: a field it leaves out stays nil in the update, an empty one is given, a
// one-time auth goes in with its algorithm, and one both set and cleared, or named by no algorithm, is refused before
// the vault.
func TestUrMailVaultPutChangesOnlyWhatItNames(t *testing.T) {
	target := &testUrMailAppTarget{client: newTestUrMailAppClient()}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	ctx := context.Background()
	reply := &urMailVaultEntryReply{}
	if err := control.Call(ctx, urMethodMailVaultPut, map[string]any{"entry_id": sidecar.Id{0x31}, "title": "a new title", "notes": "", "rotate": true}, true, reply); err != nil {
		t.Fatal(err)
	}
	if len(target.client.updates) != 1 {
		t.Fatalf("%d updates", len(target.client.updates))
	}
	update := target.client.updates[0]
	if update.EntryId != (sidecar.Id{0x31}) || update.Title == nil || *update.Title != "a new title" || update.Notes == nil || *update.Notes != "" ||
		!update.Rotate || update.Password != nil || update.Address != nil || update.Username != nil || update.Urls != nil || update.Totp != nil || update.ClearTotp {
		t.Fatalf("the update %+v", update)
	}
	if reply.Entry == nil || reply.Entry.Title != "a new title" {
		t.Errorf("the reply %+v", reply.Entry)
	}
	totp := map[string]any{"secret": []byte("another synthetic secret"), "algorithm": "sha256", "digits": 8, "period": 60}
	if err := control.Call(ctx, urMethodMailVaultPut, map[string]any{"totp": totp}, true, reply); err != nil {
		t.Fatal(err)
	}
	if added := target.client.updates[1]; added.EntryId != (sidecar.Id{}) || added.Totp == nil ||
		added.Totp.GetAlgorithm() != protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA256 || added.Totp.GetDigits() != 8 || string(added.Totp.GetSecret()) != "another synthetic secret" {
		t.Fatalf("a new entry's one-time auth %+v", added)
	}
	if reply.Entry == nil || !reply.Entry.HasTotp || reply.Entry.HasPassword || reply.Entry.HasNotes {
		t.Errorf("the new entry's reply %+v", reply.Entry)
	}
	// a password and notes that go in do not come back
	raw := json.RawMessage{}
	if err := control.Call(ctx, urMethodMailVaultPut, map[string]any{"entry_id": sidecar.Id{0x31}, "password": "a typed password", "notes": "a typed note"}, true, &raw); err != nil {
		t.Fatal(err)
	}
	if typed := target.client.updates[2]; *typed.Password != "a typed password" || *typed.Notes != "a typed note" || strings.Contains(string(raw), "a typed") {
		t.Fatalf("the reply %s", raw)
	}
	for _, params := range []map[string]any{
		{"totp": totp, "clear_totp": true},
		{"totp": map[string]any{"secret": []byte("x"), "algorithm": "md5", "digits": 6, "period": 30}},
		{"entry_id": sidecar.Id{0x31}, "state": "live"},
	} {
		if err := control.Call(ctx, urMethodMailVaultPut, params, true, &json.RawMessage{}); err == nil {
			t.Errorf("%v answered done", params)
		}
	}
	if len(target.client.updates) != 3 {
		t.Errorf("a refused put reached the vault: %d updates", len(target.client.updates))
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
	heads             []bool
	found             *sidecar.MailSearchPage
	searches          []*sidecar.MailSearchArgs
	flagRefs          [][]sidecar.MailMessageRef
	flags             []*sidecar.MailInboxFlags
	preferences       map[string]*sidecar.MailInboxPreference
	preferenceReads   int
	preferenceUpdates []*sidecar.MailInboxPreferenceUpdate
	// what CheckMessage answers: the message is gone
	goneErr error
	// what is kept, and what the next keep answers
	drafts   []*sidecar.MailDraft
	draftErr error
	// each file attached, by its draft, its name and its bytes
	files     map[sidecar.Id]string
	attachErr error
	finds     []*sidecar.MailFindArgs
	// what LoadSentPictures answers
	loadId sidecar.Id
}

func (self *testUrMailInboxClient) Find(ctx context.Context, args *sidecar.MailFindArgs) (*sidecar.MailFindResult, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.finds = append(self.finds, args)
	return &sidecar.MailFindResult{Hits: []*sidecar.MailFindHit{{Id: "202612/a", Subject: args.Text}}, Limited: true, Kept: true,
		LeftOut: &sidecar.SearchLeftOut{Text: true, BeforeMillis: 7}}, nil
}

func (self *testUrMailInboxClient) AttachDraftFile(ctx context.Context, draftId sidecar.Id, name string, source io.Reader) (*sidecar.MailDraftFile, error) {
	if self.attachErr != nil {
		return nil, self.attachErr
	}
	data, err := io.ReadAll(source)
	if err != nil {
		return nil, err
	}
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	file := &sidecar.MailDraftFile{Id: sidecar.NewId(), Name: name, Type: "text/plain", ByteCount: int64(len(data))}
	if self.files == nil {
		self.files = map[sidecar.Id]string{}
	}
	self.files[file.Id] = draftId.String() + " " + name + " " + string(data)
	return file, nil
}

func (self *testUrMailInboxClient) DetachDraftFile(ctx context.Context, draftId sidecar.Id, fileId sidecar.Id) error {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	delete(self.files, fileId)
	return nil
}

func (self *testUrMailInboxClient) Drafts(ctx context.Context) ([]*sidecar.MailDraft, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	return slices.Clone(self.drafts), nil
}

func (self *testUrMailInboxClient) KeepDraft(ctx context.Context, draft *sidecar.MailDraft) error {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	if self.draftErr != nil {
		return self.draftErr
	}
	self.drafts = append(slices.DeleteFunc(self.drafts, func(held *sidecar.MailDraft) bool { return held.Id == draft.Id }), draft)
	return nil
}

func (self *testUrMailInboxClient) DropDraft(ctx context.Context, id sidecar.Id) error {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.drafts = slices.DeleteFunc(self.drafts, func(held *sidecar.MailDraft) bool { return held.Id == id })
	return nil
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

func (self *testUrMailInboxClient) ReadMessageHead(ctx context.Context, ref sidecar.MailMessageRef, withholdSignIn bool) (*sidecar.MailInboxMessage, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.heads = append(self.heads, withholdSignIn)
	return &self.read.MailInboxMessage, nil
}

func (self *testUrMailInboxClient) ReadSent(ctx context.Context, ref sidecar.MailMessageRef) (*sidecar.MailSentMessage, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.reads = append(self.reads, ref)
	return &sidecar.MailSentMessage{Html: true, Trust: sidecar.MailTrust(self.read.Trust), Blocks: []*sidecar.MailSentBlock{
		{Kind: sidecar.MailSentBlockParagraph, Spans: []*sidecar.MailSentSpan{{Text: "a synthetic block"}}},
	}}, nil
}

func (self *testUrMailInboxClient) ReadSentPicture(ctx context.Context, ref sidecar.MailMessageRef, number int) (*sidecar.MailSentImage, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.reads = append(self.reads, ref)
	return &sidecar.MailSentImage{Type: "image/png", Width: number, Height: 1, Trust: sidecar.MailTrust(self.read.Trust), Data: []byte("a synthetic picture")}, nil
}

// It loads none where it has no loadId.
func (self *testUrMailInboxClient) LoadSentPictures(ctx context.Context, ref sidecar.MailMessageRef) (sidecar.Id, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.reads = append(self.reads, ref)
	if self.loadId == (sidecar.Id{}) {
		return sidecar.Id{}, sidecar.ErrMailSentPicturesOff
	}
	return self.loadId, nil
}

func (self *testUrMailInboxClient) ReadLoadedPicture(ctx context.Context, ref sidecar.MailMessageRef, load sidecar.Id, number int) (*sidecar.MailSentImage, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.reads = append(self.reads, ref)
	if load != self.loadId {
		return nil, sidecar.ErrMailSentPicture
	}
	return &sidecar.MailSentImage{Type: "image/jpeg", Width: number, Height: 2, Trust: sidecar.MailTrust(self.read.Trust), Data: []byte("a synthetic picture from the web")}, nil
}

// A file of 2.5 parts, its bytes telling their place.
func (self *testUrMailInboxClient) OpenFile(ctx context.Context, ref sidecar.MailMessageRef, number int) (*sidecar.MailOpenedFile, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.reads = append(self.reads, ref)
	data := testUrMailFile()
	return &sidecar.MailOpenedFile{
		MailSentFile: sidecar.MailSentFile{Number: number, Name: "lease.pdf", ByteCount: int64(len(data))}, Trust: sidecar.MailTrustUntrusted, Bytes: sidecar.BlobOf(data),
	}, nil
}

func (self *testUrMailInboxClient) CheckMessage(ctx context.Context, ref sidecar.MailMessageRef) error {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	return self.goneErr
}

func testUrMailFile() []byte {
	data := make([]byte, 5*urMailFilePartByteCount/2)
	for i := range data {
		data[i] = byte(i ^ i>>8 ^ i>>16)
	}
	return data
}

func (self *testUrMailInboxClient) Unread(ctx context.Context) (*sidecar.MailInboxUnread, error) {
	return self.unread, nil
}

func (self *testUrMailInboxClient) SearchMessages(ctx context.Context, args *sidecar.MailSearchArgs) (*sidecar.MailSearchPage, error) {
	self.inboxLock.Lock()
	defer self.inboxLock.Unlock()
	self.searches = append(self.searches, args)
	return self.found, nil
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

// Outside mail that only waits, in a downgrade's grace, taints the caller's runs as a listed message does, and a taint
// that fails answers none of it.
func TestUrMailListTaintsForOutsideMailThatWaits(t *testing.T) {
	waiting := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted)
	waiting.Waiting = true
	target := &testUrMailInboxTarget{client: &testUrMailInboxClient{
		page: &sidecar.MailInboxPage{Messages: []*sidecar.MailInboxMessage{}, Waiting: []*sidecar.MailInboxMessage{waiting}},
	}}
	control := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	page := &sidecar.MailInboxPage{}
	if err := control.Call(t.Context(), urMethodMailList, map[string]any{"network": "acme"}, false, page); err != nil {
		t.Fatal(err)
	}
	if len(page.Waiting) != 1 || !page.Waiting[0].Waiting || len(target.taints) != 1 || target.pids[0] != os.Getpid() {
		t.Fatalf("the page %+v, taints %v by %v", page, target.taints, target.pids)
	}
	target.taintErr = errors.New("the run took no taint")
	refused := &sidecar.MailInboxPage{}
	if err := control.Call(t.Context(), urMethodMailList, map[string]any{"network": "acme"}, false, refused); err == nil || len(refused.Waiting) != 0 {
		t.Fatalf("after a taint that failed: %+v, %v", refused, err)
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

	// its head alone, which taints as well and reads no text
	for _, withholdSignIn := range []bool{false, true} {
		head := &urMailReadReply{}
		params := map[string]any{"id": outside.Id, "head": true, "withhold_sign_in": withholdSignIn}
		if err := control.Call(ctx, urMethodMailRead, params, false, head); err != nil {
			t.Fatal(err)
		}
		if head.Message == nil || head.Message.Subject != outside.Subject || head.Message.Address != outside.Address || head.Message.Text != "" ||
			client.heads[len(client.heads)-1] != withholdSignIn {
			t.Errorf("the head %+v, asked %v", head.Message, client.heads)
		}
	}
	if len(client.heads) != 2 || len(client.reads) != 1 || len(target.taints) != 4 {
		t.Fatalf("%d heads, %d reads, taints %v", len(client.heads), len(client.reads), target.taints)
	}
	target.taints = target.taints[:2]

	// the message as it was sent, and a picture of it, for the person's screen
	sent, picture := &urMailReadSentReply{}, &urMailReadPictureReply{}
	if err := control.Call(ctx, urMethodMailReadSent, map[string]any{"network": "acme", "id": outside.Id}, false, sent); err != nil {
		t.Fatal(err)
	}
	if err := control.Call(ctx, urMethodMailReadPicture, map[string]any{"network": "acme", "id": outside.Id, "picture": 7}, false, picture); err != nil {
		t.Fatal(err)
	}
	if len(sent.Message.Blocks) != 1 || sent.Message.Blocks[0].Spans[0].Text != "a synthetic block" || string(picture.Data) != "a synthetic picture" ||
		picture.Width != 7 || picture.Type != "image/png" || len(target.taints) != 2 {
		t.Fatalf("as sent %+v, a picture %+v, taints %v", sent.Message, picture, target.taints)
	}

	// its pictures from the web: none where the device loads none, and else each by its number in the load
	reads := len(client.reads)
	for _, loadId := range []sidecar.Id{{}, sidecar.NewId()} {
		client.loadId = loadId
		load := &urMailLoadPicturesReply{}
		if err := control.Call(ctx, urMethodMailLoadPictures, map[string]any{"network": "acme", "id": outside.Id}, false, load); err != nil {
			t.Fatal(err)
		}
		if off := loadId == (sidecar.Id{}); load.Off != off || (load.Load == nil) != off || !off && *load.Load != loadId {
			t.Errorf("the load %s is %+v", loadId, load)
		}
	}
	for load, want := range map[sidecar.Id]string{client.loadId: "a synthetic picture from the web", sidecar.NewId(): ""} {
		picture := &urMailReadPictureReply{}
		params := map[string]any{"network": "acme", "id": outside.Id, "picture": 3, "load": load}
		if err := control.Call(ctx, urMethodMailReadPicture, params, false, picture); err != nil {
			t.Fatal(err)
		}
		if string(picture.Data) != want || picture.Refused != (want == "") {
			t.Errorf("a loaded picture is %+v", picture)
		}
	}
	client.reads = client.reads[:reads]

	// a taint that fails answers nothing of the mail
	target.taintErr = errors.New("the run store is away")
	for _, call := range []struct {
		method string
		params map[string]any
	}{
		{method: urMethodMailList}, {method: urMethodMailRead, params: map[string]any{"id": outside.Id}},
	} {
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
	if err := control.Call(ctx, urMethodMailRead, map[string]any{"id": "not an id"}, false, &json.RawMessage{}); err == nil || len(client.reads) != 4 {
		t.Errorf("a read of no id: %v, %d reads", err, len(client.reads))
	}
}

// mail.search reaches the core as asked, and taints the caller before an outside message it found goes out, a taint that
// fails answering nothing.
func TestUrMailSearchTaintsTheCallerFirst(t *testing.T) {
	found := func(trust sidecar.MailTrust) *sidecar.MailSearchPage {
		return &sidecar.MailSearchPage{Messages: []*sidecar.MailSearchMessage{{MailInboxMessage: *testUrMailInboxMessage(1, trust), Match: sidecar.MailSearchMatchConfirmed}}}
	}
	client := &testUrMailInboxClient{found: found(sidecar.MailTrustMember)}
	target := &testUrMailInboxTarget{client: client}
	control := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	params := map[string]any{"network": "acme", "text": "plans", "trash": true, "older": true, "limit": 5}
	page := &sidecar.MailSearchPage{}
	if err := control.Call(t.Context(), urMethodMailSearch, params, false, page); err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 || page.Messages[0].Id != client.found.Messages[0].Id || page.Messages[0].Match != sidecar.MailSearchMatchConfirmed || len(target.taints) != 0 {
		t.Fatalf("a member's message found %+v, taints %v", page, target.taints)
	}
	if args := client.searches[0]; args.Text != "plans" || !args.IncludeTrash || args.IncludeSpam || !args.More || args.PageSize != 5 {
		t.Errorf("the search asked %+v", args)
	}
	client.found = found(sidecar.MailTrustUntrusted)
	if err := control.Call(t.Context(), urMethodMailSearch, params, false, page); err != nil || len(target.taints) != 1 || target.pids[0] != os.Getpid() {
		t.Fatalf("an outside message found: %v, taints %v by %v", err, target.taints, target.pids)
	}
	target.taintErr = errors.New("the run store is away")
	raw := json.RawMessage{}
	if err := control.Call(t.Context(), urMethodMailSearch, params, false, &raw); err == nil || strings.Contains(string(raw), "a synthetic") {
		t.Errorf("a search with its taint failing answered %s, %v", raw, err)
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

// What a person is writing, a message as it was sent, its pictures and its files are for the person's screen: a caller under a harness, or one whose
// process the system did not report, gets none of them, and the mailbox is not read for them.
func TestUrMailScreenIsNoAgents(t *testing.T) {
	ref := testUrMailInboxMessage(1, sidecar.MailTrustMember).Id
	client := &testUrMailInboxClient{}
	target := &testUrMailInboxTarget{client: client, flagCallerErr: errUrMailFlagsPersonOnly, flagCalls: make(chan testUrMailFlagCall, 8)}
	asked := 0
	draftId := sidecar.NewId().String()
	for _, method := range urMailInboxMethods(target) {
		fields, screen := map[string]string{
			urMethodMailReadSent: `,"id":"` + ref + `"`, urMethodMailReadPicture: `,"picture":1,"id":"` + ref + `"`, urMethodMailReadFile: `,"file":1,"id":"` + ref + `"`,
			urMethodMailDrafts: "", urMethodMailKeepDraft: `,"draft":{"id":"` + draftId + `"}`, urMethodMailDropDraft: `,"id":"` + draftId + `"`,
			urMethodMailAttachFile:   `,"draft_id":"` + draftId + `","upload":"` + draftId + `","name":"a","last":true`,
			urMethodMailFind:         `,"text":"a"`,
			urMethodMailLoadPictures: `,"id":"` + ref + `"`,
			urMethodMailDetachFile:   `,"draft_id":"` + draftId + `","file":"` + draftId + `"`,
		}[method.Name]
		if !screen {
			continue
		}
		asked += 1
		params := json.RawMessage(`{"network":"acme"` + fields + `}`)
		call := &sidecar.DaemonCall{Params: params, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}}
		if reply, err := method.Handler(t.Context(), call); reply != nil || !errors.Is(err, errUrMailScreenPersonOnly) || len(target.flagCalls) != 0 {
			t.Errorf("%s to a caller nobody can name: %v, %v", method.Name, reply, err)
		}
		call.Hello.PeerPid = int64(os.Getpid())
		if reply, err := method.Handler(t.Context(), call); reply != nil || !errors.Is(err, errUrMailFlagsPersonOnly) || len(target.flagCalls) != 1 {
			t.Errorf("%s under a harness: %v, %v", method.Name, reply, err)
		}
		if checked := <-target.flagCalls; checked.network != "acme" || checked.pid != os.Getpid() {
			t.Errorf("%s asked after %+v", method.Name, checked)
		}
	}
	if asked != 10 || len(client.reads) != 0 || len(client.drafts) != 0 {
		t.Errorf("%d methods, %d reads, %d drafts", asked, len(client.reads), len(client.drafts))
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

	// AddSidecar supplies the real daemon registry here. The daemon never runs.
	daemon := newTestUrHostingDaemon(t)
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
	selectedRuns, err := selected.Sidecar().Runs()
	if err != nil {
		t.Fatal(err)
	}
	if recorded, err := selectedRuns.List(ctx); err != nil || len(recorded) != 0 || !other.Sidecar().HarnessAncestor(ctx, pid) {
		t.Fatalf("the recorded fixture run does not belong solely to the other network: %d, %v", len(recorded), err)
	}
	if own, err := selected.Sidecar().HarnessAncestorKnown(ctx, pid); err != nil || own {
		t.Fatalf("the recorded fixture run does not belong solely to the other network: %v", err)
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

// A wake needs the provenance of the exact unread result. Even an explicit false
// must cross the daemon control connection, while older results omit the field.
func TestUrMailUnreadPreservesFreshnessForWake(t *testing.T) {
	live, cached := true, false
	for _, fresh := range []*bool{&live, &cached, nil} {
		client := &testUrMailInboxClient{unread: &sidecar.MailInboxUnread{Inboxes: 3, Fresh: fresh}}
		daemon := startTestControlDaemon(t, &testUrMailInboxTarget{client: client}, nil)
		control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
		var reply sidecar.MailInboxUnread
		if err := control.Call(t.Context(), urMethodMailUnread, nil, false, &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Inboxes != 3 || (reply.Fresh == nil) != (fresh == nil) || fresh != nil && *reply.Fresh != *fresh {
			t.Fatalf("freshness %v changed in transit: %+v", fresh, reply)
		}
	}
}
