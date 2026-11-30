// The Burner methods against a fake daemon (daemon_mail.go, cmd_id.go's groups): coverage and people answer any
// control call; every vault method and mail.codes refuse an unconfirmed call or a hook session and reach nothing, and
// answer a confirmed one with the person's fields and never a TOTP secret; vault.put changes only what it names; and
// id.group_rm is a Confirm method that ur id group-rm reaches only after a yes on the terminal.

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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

func (self *testUrMailAppClient) OneTimeCodes(ctx context.Context, since time.Time) ([]*sidecar.MailOneTimeCode, error) {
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

// A client holding one entry with a password, notes and a TOTP, and one code.
func newTestUrMailAppClient() *testUrMailAppClient {
	return &testUrMailAppClient{
		entries: []*protocol.VaultEntry{{
			EntryId: sidecar.Id{0x31}.Bytes(), Address: "shop@otter-4821.acme.root.example", Title: "shop.example",
			Password: "a synthetic password", Notes: "a synthetic note", Urls: []string{"https://shop.example"},
			Totp:    &protocol.VaultTotp{Secret: []byte(testUrMailTotpSecret), Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, Digits: 6, Period: 30},
			Created: 1000, Updated: 2000, State: protocol.VaultEntryState_VAULT_ENTRY_LIVE,
		}},
		codes: []*sidecar.MailOneTimeCode{{
			Code: "418207", Source: sidecar.MailOneTimeCodeTotp, Address: "shop@otter-4821.acme.root.example", EntryId: sidecar.Id{0x31},
			Time: time.UnixMilli(1794312000000), Until: time.UnixMilli(1794312030000),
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

// Every vault method and mail.codes refuse an unconfirmed control call and every hook call, reaching nothing; a
// confirmed control call reads the entry with its password and notes, never its TOTP secret, and the codes.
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
		for _, secret := range []string{testUrMailTotpSecret, base64.StdEncoding.EncodeToString([]byte(testUrMailTotpSecret))} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s's reply carries the TOTP secret", call.method)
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
	if entry.EntryId == nil || *entry.EntryId != (sidecar.Id{0x31}) || entry.Password != "a synthetic password" || entry.Notes != "a synthetic note" ||
		!entry.HasTotp || entry.State != "live" || entry.CreatedMs != 1000 || entry.UpdatedMs != 2000 || len(entry.Urls) != 1 {
		t.Errorf("the entry %+v", entry)
	}
	codes := &urMailCodesReply{}
	if err := control.Call(ctx, urMethodMailCodes, map[string]any{"since_ms": 1}, true, codes); err != nil {
		t.Fatal(err)
	}
	if len(codes.Codes) != 1 || codes.Codes[0].Code != "418207" || codes.Codes[0].Source != "totp" || codes.Codes[0].UntilMs != 1794312030000 ||
		codes.Codes[0].EntryId == nil || codes.Codes[0].MessageId != nil {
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
	if err := control.Call(ctx, urMethodMailVaultPut, map[string]any{"entry_id": sidecar.Id{0x31}, "title": "a new title", "notes": ""}, true, reply); err != nil {
		t.Fatal(err)
	}
	if len(target.client.updates) != 1 {
		t.Fatalf("%d updates", len(target.client.updates))
	}
	update := target.client.updates[0]
	if update.EntryId != (sidecar.Id{0x31}) || update.Title == nil || *update.Title != "a new title" || update.Notes == nil || *update.Notes != "" ||
		update.Password != nil || update.Address != nil || update.Username != nil || update.Urls != nil || update.Totp != nil || update.ClearTotp {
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
	if reply.Entry == nil || !reply.Entry.HasTotp || strings.Contains(reply.Entry.Notes+reply.Entry.Password, "another synthetic secret") {
		t.Errorf("the new entry's reply %+v", reply.Entry)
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
	if len(target.client.updates) != 2 {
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
