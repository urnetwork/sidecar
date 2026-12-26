//go:build !sidecar_http && !js && !ios_extension

// The private mailbox settings through MailClient, with real ACL states and a conditional-write mailbox.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Hiding one inbox changes only All inboxes, and a category and an unset inbox keep their existing behavior.
func TestMailInboxSettingsSelectAndCountAllInboxes(t *testing.T) {
	ctx := t.Context()
	otherAddress := "bea@acme.root.example"
	world, _ := newTestMailInboxWorld(t,
		testMailInboxEntry(1, otherAddress, 10),
		testMailInboxEntry(2, strings.ToUpper(testMailIngestRecipient), 20),
		testMailInboxEntry(3, testMailInboxBurnerAddress, 30),
	)
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bea"}); err != nil {
		t.Fatal(err)
	}
	all := &MailInboxSelect{Inboxes: true}
	args := &MailListArgs{Folder: MailFolderInbox}
	before, err := world.client.ListSelected(ctx, all, args)
	if err != nil {
		t.Fatal(err)
	}
	if ids := testMailInboxIds(before.Messages); !slices.Equal(ids, []string{testMailInboxIdOf(2), testMailInboxIdOf(1)}) {
		t.Fatalf("unset All inboxes: %v", ids)
	}
	unset, err := world.client.Unread(ctx)
	if err != nil || unset.Inboxes != 2 {
		t.Fatalf("unset counts: %+v, %v", unset, err)
	}

	hide, name := false, "Receipts"
	update := &MailInboxPreferenceUpdate{
		Address: strings.ToUpper(testMailIngestRecipient), DisplayName: &name, InAllInboxes: &hide, Notify: &hide,
	}
	if err := world.client.SetInboxSettings(ctx, update); err != nil {
		t.Fatal(err)
	}
	preferences, err := world.client.InboxSettings(ctx)
	if err != nil || len(preferences) != 1 || preferences[testMailIngestRecipient] == nil ||
		*preferences[testMailIngestRecipient] != (MailInboxPreference{DisplayName: "Receipts"}) {
		t.Fatalf("settings: %+v, %v", preferences, err)
	}
	after, err := world.client.ListSelected(ctx, all, args)
	if err != nil {
		t.Fatal(err)
	}
	if ids := testMailInboxIds(after.Messages); !slices.Equal(ids, []string{testMailInboxIdOf(1)}) {
		t.Fatalf("All inboxes: %v", ids)
	}
	selected, err := world.client.ListSelected(ctx, &MailInboxSelect{Addresses: []string{testMailIngestRecipient}}, args)
	if err != nil {
		t.Fatal(err)
	}
	if ids := testMailInboxIds(selected.Messages); !slices.Equal(ids, []string{testMailInboxIdOf(2)}) {
		t.Fatalf("explicit selection: %v", ids)
	}
	counts, err := world.client.Unread(ctx)
	if err != nil || counts.Inboxes != 1 || len(counts.Addresses) != 2 || len(counts.Burners) != 1 {
		t.Fatalf("counts: %+v, %v", counts, err)
	}
}

// A client's normal reads are stale until it asks for the current head. It can also be held at its first write.
type testMailInboxPreferenceRacingStore struct {
	*mailTestStore
	writing    chan struct{}
	proceed    chan struct{}
	attempts   int
	freshReads int
	stale      *mailTestFile
}

func (self *testMailInboxPreferenceRacingStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if path == MailInboxPreferencesPath && self.freshReads == 0 {
		return self.stale.content, self.stale.version, nil
	}
	return self.mailTestStore.Read(ctx, path, maxByteCount)
}

func (self *testMailInboxPreferenceRacingStore) readFresh(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	self.freshReads += 1
	return self.mailTestStore.Read(ctx, path, maxByteCount)
}

func (self *testMailInboxPreferenceRacingStore) Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	self.attempts += 1
	if self.attempts == 1 {
		close(self.writing)
		select {
		case <-self.proceed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return self.mailTestStore.Write(ctx, writes)
}

// A second device on the same access log and shared mailbox, with its own core and app state.
type testMailInboxPreferenceParts struct {
	*mailClientTestParts
	deviceId Id
	mail     mailStore
}

func (self *testMailInboxPreferenceParts) store(repoId Id) mailStore {
	return self.mail
}

func (self *testMailInboxPreferenceParts) repos(args *MailReposArgs) *MailRepos {
	return self.world.repos.repos(self.deviceId)
}

func newTestMailInboxPreferenceDevice(t *testing.T, world *mailClientTestWorld, deviceId Id, store mailStore) *MailClient {
	t.Helper()
	client, err := NewMailClient(&MailClientArgs{NetworkId: testNetworkId, SidecarId: deviceId, Store: newTestMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(deviceId, nil, nil, nil)
	if err := engine.Install(world.repos.state(), nil); err != nil {
		t.Fatal(err)
	}
	client.partsOverride = &testMailInboxPreferenceParts{
		mailClientTestParts: &mailClientTestParts{world: world}, deviceId: deviceId, mail: store,
	}
	client.Bind(&MailBinding{Engine: engine, Network: testMailIngestNetwork, Gate: world.gate, Api: world.api})
	t.Cleanup(client.Close)
	return client
}

// Both devices read the same version. The blocked editor loses, refreshes its head, and reapplies only its field.
func TestMailInboxSettingsMergeConcurrentDevices(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	phoneId := world.repos.fixture.device(world.member, world.device.Bytes())
	world.repos.rebuild()
	world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	silent, initial, renamed := false, "Initial", "Receipts"
	if err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, DisplayName: &initial}); err != nil {
		t.Fatal(err)
	}
	mailbox := &testMailInboxPreferenceRacingStore{
		mailTestStore: world.ingest.store, writing: make(chan struct{}), proceed: make(chan struct{}),
		stale: world.ingest.store.file(MailInboxPreferencesPath),
	}
	phone := newTestMailInboxPreferenceDevice(t, world, phoneId, mailbox)
	reported := make(chan error, 1)
	go func() {
		reported <- phone.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, Notify: &silent})
	}()
	select {
	case <-mailbox.writing:
	case err := <-reported:
		t.Fatalf("the phone returned before its write: %v", err)
	}
	renameErr := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, DisplayName: &renamed})
	close(mailbox.proceed)
	phoneErr := <-reported
	if renameErr != nil || phoneErr != nil || mailbox.attempts != 2 || mailbox.freshReads != 2 {
		t.Fatalf("rename %v; phone %v, writes %d, fresh reads %d", renameErr, phoneErr, mailbox.attempts, mailbox.freshReads)
	}
	for _, device := range []*MailClient{world.client, phone} {
		settings, err := device.InboxSettings(ctx)
		want := MailInboxPreference{DisplayName: renamed, InAllInboxes: true}
		if err != nil || settings[testMailIngestRecipient] == nil || *settings[testMailIngestRecipient] != want {
			t.Fatalf("device settings: %+v, %v", settings, err)
		}
	}
}

// A cached value already matching a requested reset must not make the editor skip a later committed change.
func TestMailInboxSettingsVerifyACachedNoop(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	phoneId := world.repos.fixture.device(world.member, world.device.Bytes())
	world.repos.rebuild()
	world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	name, notify, silent := "Receipts", true, false
	if err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	mailbox := &testMailInboxPreferenceRacingStore{
		mailTestStore: world.ingest.store, writing: make(chan struct{}), proceed: make(chan struct{}),
		stale: world.ingest.store.file(MailInboxPreferencesPath),
	}
	close(mailbox.proceed)
	phone := newTestMailInboxPreferenceDevice(t, world, phoneId, mailbox)
	if err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, Notify: &silent}); err != nil {
		t.Fatal(err)
	}
	if err := phone.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, Notify: &notify}); err != nil {
		t.Fatal(err)
	}
	settings, err := world.client.InboxSettings(ctx)
	want := MailInboxPreference{DisplayName: name, InAllInboxes: true, Notify: true}
	if err != nil || settings[testMailIngestRecipient] == nil || *settings[testMailIngestRecipient] != want ||
		mailbox.freshReads != 1 || mailbox.attempts != 1 {
		t.Fatalf("a confirmed reset: settings %+v, fresh reads %d, writes %d, %v", settings, mailbox.freshReads, mailbox.attempts, err)
	}
}

// Another device can clear a row and free the only slot even while the cached table still appears full.
func TestMailInboxSettingsUseCommittedCapacity(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	phoneId := world.repos.fixture.device(world.member, world.device.Bytes())
	world.repos.rebuild()
	world.enable()
	world.client.settings.Inbox.PreferenceFormat.EntryMaxCount = 1
	for _, localPart := range []string{"bo", "bea"} {
		if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: localPart}); err != nil {
			t.Fatal(err)
		}
	}
	name, empty := "Receipts", ""
	if err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	mailbox := &testMailInboxPreferenceRacingStore{
		mailTestStore: world.ingest.store, writing: make(chan struct{}), proceed: make(chan struct{}),
		stale: world.ingest.store.file(MailInboxPreferencesPath),
	}
	close(mailbox.proceed)
	phone := newTestMailInboxPreferenceDevice(t, world, phoneId, mailbox)
	phone.settings.Inbox.PreferenceFormat.EntryMaxCount = 1
	if err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, DisplayName: &empty}); err != nil {
		t.Fatal(err)
	}
	otherAddress := "bea@acme.root.example"
	if err := phone.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: otherAddress, DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	preferences, err := world.client.InboxSettings(ctx)
	if err != nil || len(preferences) != 1 || preferences[otherAddress] == nil || preferences[otherAddress].DisplayName != name ||
		mailbox.freshReads != 1 || mailbox.attempts != 1 {
		t.Fatalf("reused capacity: preferences %+v, fresh reads %d, writes %d, %v", preferences, mailbox.freshReads, mailbox.attempts, err)
	}
}

// A group member's settings go to their personal mailbox and do not change the group's address book entry.
func TestMailInboxSettingsKeepGroupPreferencesInTheMemberMailbox(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	world.enable()
	repo, err := world.client.CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "team", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	groupId := repo.RepoId()
	world.configAuthority.own(groupId, world.device)
	groupStore := newMailIngestTestWorld(t)
	world.groups = map[Id]*mailIngestTestWorld{groupId: groupStore}
	if err := world.client.AddGroupMember(ctx, "team", world.member); err != nil {
		t.Fatal(err)
	}
	address, name := "team@acme.root.example", "My team"
	configPath := testMailConfigAddressPath(t, address)
	configVersions := world.configRepo.versionCount(configPath)
	if err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: address, DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	preferences, err := world.client.InboxSettings(ctx)
	if err != nil || preferences[address] == nil || preferences[address].DisplayName != name {
		t.Fatalf("group preferences: %+v, %v", preferences, err)
	}
	if world.ingest.store.file(MailInboxPreferencesPath) == nil || groupStore.store.file(MailInboxPreferencesPath) != nil ||
		world.configRepo.versionCount(configPath) != configVersions {
		t.Fatal("group preferences missed the private mailbox or changed a shared record")
	}
}

// Only known inboxes of a consented device's member accept preferences.
func TestMailInboxSettingsRejectUnknownAndUnconsented(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	unconsentedId := world.repos.fixture.device(world.member)
	world.repos.rebuild()
	world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	name := "Receipts"
	for _, address := range []string{"unknown@acme.root.example", testMailInboxBurnerAddress} {
		err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: address, DisplayName: &name})
		if !errors.Is(err, ErrMailClientInvalid) || strings.Contains(err.Error(), address) {
			t.Fatalf("invalid inbox result: %v", err)
		}
	}
	unconsented := newTestMailInboxPreferenceDevice(t, world, unconsentedId, world.ingest.store)
	err := unconsented.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, DisplayName: &name})
	if !errors.Is(err, ErrMailInboxPreferenceNotConsented) {
		t.Fatalf("unconsented write: %v", err)
	}
	if _, err := unconsented.InboxSettings(ctx); !errors.Is(err, ErrMailInboxPreferenceNotConsented) {
		t.Fatalf("unconsented read: %v", err)
	}
	if file := world.ingest.store.file(MailInboxPreferencesPath); file != nil {
		t.Fatal("a refused action wrote preferences")
	}
}

// A member is told of their mail until the notifications of every address of theirs are off. A burner's names have no
// switch, so a live one keeps them on, and a paused one, which takes no mail, doesn't.
func TestMailNotifiesUntilEveryAddressIsOff(t *testing.T) {
	ctx := t.Context()
	world := newMailBurnerTestWorld(t)
	mailboxId, err := world.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	requireNotifies := func(want bool) {
		t.Helper()
		if notifies, err := world.client.notifies(ctx, mailboxId); err != nil || notifies != want {
			t.Fatalf("the member is told of mail: %t, %v; want %t", notifies, err, want)
		}
	}
	setNotify := func(address string, notify bool) {
		t.Helper()
		if err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: address, Notify: &notify}); err != nil {
			t.Fatal(err)
		}
	}
	requireNotifies(true)
	for _, localPart := range []string{"cleo", "dora"} {
		if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: localPart}); err != nil {
			t.Fatal(err)
		}
	}
	config, err := world.client.syncedConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := config.Addresses()
	if err != nil {
		t.Fatal(err)
	}
	own := ""
	for _, address := range addresses {
		if address.Known && address.MailboxRepoId == mailboxId {
			requireNotifies(true)
			own = address.Address
			setNotify(own, false)
		}
	}
	requireNotifies(false)
	setNotify(own, true)
	requireNotifies(true)
	setNotify(own, false)

	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "https://shop.example.org/signup"})
	if err != nil {
		t.Fatal(err)
	}
	requireNotifies(true)
	if err := world.client.PauseBurner(ctx, created.Label, true); err != nil {
		t.Fatal(err)
	}
	requireNotifies(false)
}
