//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The member search's listing of its repos beside a sync of the team directory (search_member_host.go's Repos;
// search_sync_wait.go; QD-1721): a search's listing waits for the sync and takes the directory's age, and a listing that
// carries no wait, as a status's, leaves the directory out.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The search source of a team's owner device, whose reader holds the team directory's log read whole, and that log.
func newTestMemberRepos(t *testing.T) (*memberSearchSource, Id, *recordReadLog) {
	t.Helper()
	net := newTestConfigNet(t)
	directoryId := testConfigId("directory repo")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: directoryId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY,
	})
	source, log := newTestMemberReposOf(t, net, net.owner, directoryId)
	return source, directoryId, log
}

// The search source of one of net's devices, and the directory's log as its reader holds it.
func newTestMemberReposOf(t *testing.T, net *testConfigNet, device testConfigDevice, directoryId Id) (*memberSearchSource, *recordReadLog) {
	t.Helper()
	host := newSearchTestSidecar(t, nil)
	running := host.sidecar
	if _, err := host.instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	running.networkId = &net.networkId
	running.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey()}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	running.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	authority := newTestActAuthority()
	authority.sidecars[device.sidecarId] = net.log.State().Sidecar(device.sidecarId)
	t.Cleanup(running.InstallAuthority(authority))
	member := &memberSearchHost{running: running, ctx: t.Context()}
	search := running.searchOf()
	search.stateLock.Lock()
	search.member = member
	search.stateLock.Unlock()
	log := &recordReadLog{logId: directoryId, complete: true, searchRevision: 3}
	source := &memberSearchSource{
		host: member, evs: &EvsClient{args: &EvsClientArgs{NetworkId: net.networkId}},
		record: &SidecarRecord{
			writer: &recordWriter{sidecarId: device.sidecarId, authFunc: func() RecordAuthView { return NewRecordAuthView(net.log.State()) }},
			reader: &RecordReader{logs: map[Id]*recordReadLog{directoryId: log}},
		},
	}
	return source, log
}

// A device another member's admin admitted for Dana reads none of her vault until a device of hers confirms it, and
// says so: the vault is listed as waiting for consent. Her secrets are never listed, nor is anybody else's vault.
func TestMemberSearchListsAParkedDevicesOwnVaultAsConsentPending(t *testing.T) {
	net := newTestConfigNet(t)
	dana, laptop := net.consentedMember("dana")
	_, benLaptop := net.consentedMember("ben")
	create := func(signer testConfigDevice, label string, kind protocol.RepoKind) Id {
		repoId := testConfigId(label)
		net.mustPost(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
		return repoId
	}
	vault := create(laptop, "dana vault", protocol.RepoKind_REPO_KIND_VAULT)
	secret := create(laptop, "dana secret", protocol.RepoKind_REPO_KIND_SECRET)
	benVault := create(benLaptop, "ben vault", protocol.RepoKind_REPO_KIND_VAULT)
	phone := net.device("dana phone", dana)
	net.admitDevice(net.owner, phone, 0)
	source, _ := newTestMemberReposOf(t, net, phone, testConfigId("directory repo"))
	repos, err := source.Repos(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var pending *SearchScopeRepo
	for _, repo := range repos {
		switch repo.RepoId {
		case vault:
			pending = repo
		case secret, benVault:
			t.Fatalf("a parked phone lists %+v", repo)
		}
	}
	if pending == nil || !pending.ConsentPending || pending.Readable || len(pending.Refs) != 0 || !pending.valid() {
		t.Fatalf("the parked phone's own vault is %+v of %d repos", pending, len(repos))
	}
	scoped, excluded := searchResolveScope(repos, &SearchRequest{})
	reasons := map[Id]string{}
	for _, exclusion := range excluded {
		reasons[exclusion.RepoId] = exclusion.Reason
	}
	if len(scoped) != 0 || reasons[vault] != SearchExcludedConsentPending || reasons[secret] != "" || reasons[benVault] != "" {
		t.Fatalf("its search covers %d refs and leaves out %+v", len(scoped), excluded)
	}

	// an entry about something else leaves it waiting, and ends no search that says so
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(net.owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false))
	if !pending.valid() {
		t.Fatal("the choice of an indexer ended the parked phone's search")
	}
	net.mustPost(laptop, bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{Header: net.header(), SidecarId: phone.sidecarId.Bytes()})
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if !acl.ConsentedFor(phone.sidecarId, dana) || memberSearchConsentPending(acl, phone.sidecarId, acl.Repo(vault)) || pending.valid() {
		t.Fatal("the vault still waits for consent once Dana confirmed her phone")
	}
}

// A search open while the config moves goes on unless the entry changes what this device may see of the repo it reads
// (D-MCP-25): the choice of an indexer, another device's admission, another repo and a grant to somebody else end none,
// and a lost read or a new set of path rules ends the search of its own repo alone.
func TestMemberSearchOutlastsConfigEntriesAboutSomethingElse(t *testing.T) {
	net := newTestConfigNet(t)
	dana, phone := net.consentedMember("dana")
	ben, benLaptop := net.consentedMember("ben")
	create := func(signer testConfigDevice, label string, kind protocol.RepoKind) Id {
		repoId := testConfigId(label)
		net.mustPost(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
		return repoId
	}
	grant := func(repoId Id, subject Id, role protocol.RepoGrantRole) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{Header: net.header(), RepoId: repoId.Bytes(), Subject: subject.Bytes(), Role: role})
	}
	farm := create(net.owner, "farm", protocol.RepoKind_REPO_KIND_GENERAL)
	ruled := create(net.owner, "ruled", protocol.RepoKind_REPO_KIND_GENERAL)
	inbox := create(net.owner, "drop box", protocol.RepoKind_REPO_KIND_GENERAL)
	vault := create(phone, "dana vault", protocol.RepoKind_REPO_KIND_VAULT)
	grant(farm, dana, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER)
	grant(ruled, dana, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER)
	grant(inbox, dana, protocol.RepoGrantRole_REPO_GRANT_ROLE_DEPOSIT)
	source, _ := newTestMemberReposOf(t, net, phone, testConfigId("directory repo"))
	// what a search opened now holds of each repo
	opened := map[Id]*SearchScopeRepo{}
	for _, repoId := range []Id{farm, ruled, inbox, vault} {
		opened[repoId] = testMemberRepoListed(t, source, repoId)
	}
	if !opened[farm].Readable || !opened[ruled].Readable || !opened[inbox].DepositOnly || !opened[vault].Readable {
		t.Fatalf("the phone lists %+v", opened)
	}
	stand := func(what string, want ...Id) {
		t.Helper()
		for repoId, repo := range opened {
			if repo.valid() != slices.Contains(want, repoId) {
				t.Errorf("after %s the search of %s goes on: %t", what, repoId, repo.valid())
			}
		}
	}
	stand("nothing", farm, ruled, inbox, vault)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(net.owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false))
	stand("the choice of an indexer", farm, ruled, inbox, vault)
	net.admitDevice(phone, net.device("dana laptop", dana), 0)
	stand("the admission of another device", farm, ruled, inbox, vault)
	create(benLaptop, "ben vault", protocol.RepoKind_REPO_KIND_VAULT)
	stand("another repo", farm, ruled, inbox, vault)
	grant(farm, ben, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER)
	stand("a grant to somebody else", farm, ruled, inbox, vault)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_PREFIX_RULES, net.prefixRules(ruled))
	stand("rules for the paths of one", farm, inbox, vault)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: net.header(), RepoId: farm.Bytes(), Subject: dana.Bytes()})
	stand("a lost read", inbox, vault)
	grant(inbox, dana, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER)
	stand("a repo it can read now", vault)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	stand("the phone's own revocation")
}

// The search source of a device that has the keys of a general repo and never read it: the source, the repo, its ref key
// and the sync that follows its indexes.
func newTestMemberUnreadRepo(t *testing.T) (*memberSearchSource, Id, *EvsRefKey, *SearchSync) {
	t.Helper()
	net := newTestConfigNet(t)
	keys, generations := gkmTestLadder(t, newGkmTestSigner("search"))
	repoId := keys[0].RepoId()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	source, _ := newTestMemberReposOf(t, net, net.owner, testConfigId("directory repo"))
	held, err := (&gkmHeldGeneration{generation: generations[0], key: keys[0]}).encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := source.host.running.instance.secrets(net.networkId, gkmUpkeepSecretsNamespace).Put(gkmGenerationRecordName(repoId, 1), held); err != nil {
		t.Fatal(err)
	}
	source.evs = newEvsTestClient(t, nil, newEvsTestStore(t)).client
	source.evs.args.NetworkId = net.networkId
	source.syncer, source.policy = newTestSyncWorld(t, false).sync, newTestEngineWorld(t, nil).policy
	refKey, err := NewEvsRefKey(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	return source, repoId, refKey, source.syncer
}

// The repo as source lists it.
func testMemberRepoListed(t *testing.T, source *memberSearchSource, repoId Id) *SearchScopeRepo {
	t.Helper()
	repos, err := source.Repos(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(repos, func(repo *SearchScopeRepo) bool { return repo.RepoId == repoId })
	if index < 0 {
		t.Fatalf("the repo is not among %d repos", len(repos))
	}
	return repos[index]
}

// A repo's git main is searched through ur/index from the time a round has read its mode: the index the device follows
// is that ref's, main counts its own versions past what it covers, and the index of main itself, which never exists, is
// followed no more. Before, a query leaves main out as not indexed.
func TestMemberSearchReadsAGitRepoThroughItsCompanionIndex(t *testing.T) {
	source, repoId, refKey, syncer := newTestMemberUnreadRepo(t)
	source.host.learned = make(chan struct{}, 1)
	mainRefId, err := EvsRefId(refKey, EvsMainRefName)
	if err != nil {
		t.Fatal(err)
	}
	indexRefId, err := EvsRefId(refKey, EvsIndexRefName)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.evs.pins.Raise(&EvsPin{RepoId: repoId, RefId: mainRefId, Version: 3, Chain: [32]byte{3}}); err != nil {
		t.Fatal(err)
	}
	if refs := testMemberRepoListed(t, source, repoId).Refs; len(refs) != 1 || refs[0].Companion || !refs[0].Unbuilt || refs[0].indexId() != mainRefId {
		t.Fatalf("before a round read its mode: %+v", refs)
	}
	source.learnGit(repoId, mainRefId)
	<-source.host.learned
	source.learnGit(repoId, mainRefId)
	select {
	case <-source.host.learned:
		t.Fatal("one ref's mode is learned twice")
	default:
	}
	refs := testMemberRepoListed(t, source, repoId).Refs
	if len(refs) != 1 || refs[0].RefId != mainRefId || !refs[0].Default || !refs[0].Companion || !refs[0].git || refs[0].heldWhole || !refs[0].Unbuilt ||
		refs[0].indexId() != indexRefId || source.indexId(repoId, mainRefId) != indexRefId {
		t.Fatalf("once a round read its mode: %+v", refs)
	}
	refs[0].indexedThrough = 2
	if covered := refs[0].coveredVersion(SearchSyncPin{Version: 40}); covered != 2 || source.uncovered(repoId, mainRefId, covered) != 1 {
		t.Fatalf("main at 3 whose index covers 2: %d not yet searchable past %d", source.uncovered(repoId, mainRefId, covered), covered)
	}
	if syncer.refs[[2]Id{repoId, mainRefId}] != nil {
		t.Fatal("the index of main itself is still followed")
	}
	if followed := syncer.refs[[2]Id{repoId, indexRefId}]; followed == nil || !followed.args.companion {
		t.Fatalf("ur/index is followed as %+v", followed)
	}
}

// A repo the device has keys of and has never read is followed and leased, with no ref a query could scan yet.
func TestMemberSearchFollowsARepoThisDeviceHasNotRead(t *testing.T) {
	source, repoId, refKey, syncer := newTestMemberUnreadRepo(t)
	mainRefId, err := EvsRefId(refKey, EvsMainRefName)
	if err != nil {
		t.Fatal(err)
	}
	leased := []Id{}
	source.lease = func(repoId Id, ref *SearchScopeRef) *memberSearchLease {
		leased = append(leased, repoId, ref.indexId())
		return &memberSearchLease{cancel: func() {}}
	}
	for range 2 {
		if refs := testMemberRepoListed(t, source, repoId).Refs; len(refs) != 0 {
			t.Fatalf("the unread repo lists %+v", refs)
		}
	}
	if !slices.Equal(leased, []Id{repoId, mainRefId}) || syncer.refs[[2]Id{repoId, mainRefId}] == nil {
		t.Fatalf("leased %v, want the main ref %s once", leased, mainRefId)
	}
}

// The directory as the source lists it, failing the test where it lists none.
func testMemberReposDirectory(t *testing.T, ctx context.Context, source *memberSearchSource, directoryId Id) *SearchScopeRepo {
	t.Helper()
	repos, err := source.Repos(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, repo := range repos {
		if repo.RepoId == directoryId {
			return repo
		}
	}
	t.Fatalf("the directory is not among %d repos", len(repos))
	return nil
}

// A search's listing that starts during a sync of the directory waits for it to end, then takes the directory's age,
// which stands. A listing that carries no wait takes no age while the sync reads.
func TestMemberSearchReposWaitOutASyncOfTheDirectory(t *testing.T) {
	source, directoryId, log := newTestMemberRepos(t)
	want := memberSearchAge(DefaultRecordRetentionSettings().DirectorySearchableDays, DefaultRecordRetentionSettings().Day)
	if repo := testMemberReposDirectory(t, t.Context(), source, directoryId); repo.SearchableAge != want || !repo.valid() {
		t.Fatalf("the directory read whole: age %s, want %s", repo.SearchableAge, want)
	}
	reader := source.record.Reader()
	log.syncLock.Lock()
	reader.stateLock.Lock()
	log.complete = false
	reader.stateLock.Unlock()
	if repo := testMemberReposDirectory(t, t.Context(), source, directoryId); repo.SearchableAge != 0 {
		t.Fatalf("a listing with no wait took the age of a log being read: %s", repo.SearchableAge)
	}
	clock := newTestConfigClock()
	listed := make(chan *SearchScopeRepo, 1)
	go func() {
		repos, err := source.Repos(withSearchSyncWait(t.Context(), clock, 2*time.Second))
		if err != nil {
			t.Error(err)
		}
		var directory *SearchScopeRepo
		for _, repo := range repos {
			if repo.RepoId == directoryId {
				directory = repo
			}
		}
		listed <- directory
	}()
	testSyncWaitArms(t, clock, listed)
	reader.stateLock.Lock()
	log.complete = true
	reader.stateLock.Unlock()
	log.syncLock.Unlock()
	if repo := testSyncWaitAnswer(t, listed); repo == nil || repo.SearchableAge != want || !repo.valid() {
		t.Fatalf("the directory once its sync ended: %+v", repo)
	}
}

// A mailbox stays in its member's searches after a message lands and after its table's age: a round of its index and a
// search that names it each read the member's mail table again first. A search of another repo reads no mail.
func TestMemberSearchReadsTheMailTableAgain(t *testing.T) {
	net := newTestConfigNet(t)
	_, laptop := net.consentedMember("dana")
	create := func(label string, kind protocol.RepoKind) Id {
		repoId := testConfigId(label)
		net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
		return repoId
	}
	mailboxId, notesId := create("dana mailbox", protocol.RepoKind_REPO_KIND_MAILBOX), create("dana notes", protocol.RepoKind_REPO_KIND_GENERAL)
	source, _ := newTestMemberReposOf(t, net, laptop, testConfigId("directory repo"))
	month, mailbox := MailYearMonth(202611), newMailTestStore()
	testMailAppend(t, mailbox, testMailSearchEntry(1, testMailDayMillis(month, 1), 0, ""))
	view := NewMailView(&MailViewArgs{MailboxId: mailboxId, Mailbox: mailbox, Settings: DefaultMailStoreSettings()})
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(laptop.sidecarId, nil, nil, nil)
	if err := engine.Install(acl, nil); err != nil {
		t.Fatal(err)
	}
	source.host.running.mail.Store(&MailClient{
		networkId: net.networkId, sidecarId: laptop.sidecarId, clock: source.host.running.clock, settings: DefaultMailSettings(),
		views: map[Id]*MailView{mailboxId: view}, binding: &MailBinding{Evs: source.evs, Engine: engine},
	})
	join := source.mailJoin()
	if join == nil {
		t.Fatal("the member's mail has no search table")
	}
	index := &memberIndexSource{member: source, store: newIndexEvsStore(&EvsRepo{repoId: mailboxId}, nil, false), kind: protocol.RepoKind_REPO_KIND_MAILBOX}
	if index.readable() {
		t.Fatal("a mailbox no table names was read")
	}
	if err := source.syncMail(t.Context(), notesId); err != nil || join.fresh() {
		t.Fatalf("a round of another repo read the mail table: %v", err)
	}
	if err := source.syncMail(t.Context(), mailboxId); err != nil || source.heldMail(t.Context(), mailboxId) == nil || !index.readable() {
		t.Fatalf("the mailbox's round did not read the mail table: %v", err)
	}
	// a message lands: what the round answers must not refuse it
	join.Invalidate()
	if source.heldMail(t.Context(), mailboxId) != nil || !index.readable() {
		t.Fatal("a landed message ended the round of its mailbox's index")
	}

	search := &SearchEngine{args: SearchEngineArgs{Scope: source}, clock: source.host.running.clock}
	ctx := withSearchSyncWait(t.Context(), search.clock, DefaultSidecarSettings().Search.RecordSyncWaitTimeout)
	search.refreshMail(ctx, []Id{notesId})
	if join.fresh() {
		t.Fatal("a search of another repo read the mail table")
	}
	search.refreshMail(ctx, []Id{notesId, mailboxId})
	if source.heldMail(t.Context(), mailboxId) == nil {
		t.Fatal("a search that names the mailbox did not wait for its table")
	}
	join.Invalidate()
	search.refreshMail(ctx, nil)
	if source.heldMail(t.Context(), mailboxId) == nil {
		t.Fatal("a search of everything did not wait for the mail table")
	}
	// a read that has waited for the store as long as a search may holds no later search of everything up
	join.Invalidate()
	func() {
		source.host.mailSyncLock.Lock()
		defer source.host.mailSyncLock.Unlock()
		source.host.mailSynced, source.host.mailSyncStartedAt = make(chan struct{}), search.clock.Now().Add(-time.Minute)
	}()
	search.refreshMail(withSearchSyncWait(t.Context(), search.clock, time.Second), nil)
	if source.heldMail(t.Context(), mailboxId) != nil {
		t.Fatal("the mail table was read while another read of it ran")
	}
}

// A member's device over its own mailbox: the mail its client reads, and the mailbox's index as a round left it, at the
// pin of the ref it covers.
type testMemberMailSearch struct {
	net       *testConfigNet
	source    *memberSearchSource
	world     *testSyncWorld
	mailbox   *mailTestStore
	mailboxId Id
	mainRefId Id
	month     MailYearMonth
	settings  *MailSettings
}

// The mailbox holds message 1, 2 and so on, one a document, and nothing has read its table.
func newTestMemberMailSearch(t *testing.T, documents func(month MailYearMonth) []*indexPendingDocument) *testMemberMailSearch {
	t.Helper()
	net := newTestConfigNet(t)
	_, laptop := net.consentedMember("dana")
	keys, generations := gkmTestLadder(t, newGkmTestSigner("search"))
	mailboxId := keys[0].RepoId()
	net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: mailboxId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
	})
	source, _ := newTestMemberReposOf(t, net, laptop, testConfigId("directory repo"))
	running := source.host.running
	held, err := (&gkmHeldGeneration{generation: generations[0], key: keys[0]}).encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := running.instance.secrets(net.networkId, gkmUpkeepSecretsNamespace).Put(gkmGenerationRecordName(mailboxId, 1), held); err != nil {
		t.Fatal(err)
	}
	refKey, err := NewEvsRefKey(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	mainRefId, err := EvsRefId(refKey, EvsMainRefName)
	if err != nil {
		t.Fatal(err)
	}

	month, mailbox := MailYearMonth(202611), newMailTestStore()
	pushed := documents(month)
	for index := range pushed {
		testMailAppend(t, mailbox, testMailSearchEntry(uint64(index+1), testMailDayMillis(month, index+1), 0, ""))
	}
	world := newTestSyncWorld(t, true)
	world.repoId, world.refId = mailboxId, mainRefId
	world.source = newTestSyncSource(t, world.head.ref, mailboxId, mainRefId)
	world.restart(t)
	// a mailbox is searched by mail's own root alone (QD-2016)
	indexed := &testEngineWorld{sync: world, scope: &testSearchScope{repos: []*SearchScopeRepo{{RepoId: mailboxId}}}}
	testFollowMailRoot(t, indexed, false)
	testPushMailRoot(t, indexed, pushed...)
	pin := world.snapshot(t).Pin()
	source.evs = newEvsTestClient(t, nil, newEvsTestStore(t)).client
	source.evs.args.NetworkId = net.networkId
	if err := source.evs.pins.Raise(&EvsPin{RepoId: mailboxId, RefId: mainRefId, Version: pin.Version, Chain: pin.Chain}); err != nil {
		t.Fatal(err)
	}
	source.syncer = world.sync
	source.policy = testNewSearchPolicy(t, world.cache.settings, nil, world.cache.clock, &SearchConditions{DaemonHost: true})
	source.followed = map[[2]Id]bool{{mailboxId, mainRefId}: false}

	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(laptop.sidecarId, nil, nil, nil)
	if err := engine.Install(acl, nil); err != nil {
		t.Fatal(err)
	}
	settings := DefaultMailSettings()
	running.mail.Store(&MailClient{
		networkId: net.networkId, sidecarId: laptop.sidecarId, clock: running.clock, settings: settings,
		views:   map[Id]*MailView{mailboxId: NewMailView(&MailViewArgs{MailboxId: mailboxId, Mailbox: mailbox, Settings: DefaultMailStoreSettings()})},
		binding: &MailBinding{Evs: source.evs, Engine: engine},
	})
	return &testMemberMailSearch{
		net: net, source: source, world: world, mailbox: mailbox, mailboxId: mailboxId, mainRefId: mainRefId, month: month, settings: settings,
	}
}

// Lets the table grow as old as it may be for a search that starts.
func (self *testMemberMailSearch) age() {
	self.source.host.running.clock.(*searchTestClock).advance(self.settings.Search.RefreshInterval)
}

// An indexer's other devices are served its member's mail under the last whole table, and a search here starts only within
// the table's age: an indexer nobody searches on reads its table no more, and refused every remote search of the mailbox a
// refresh interval after each sync.
func TestMemberSearchServesMailPastItsTablesAge(t *testing.T) {
	mail := newTestMemberMailSearch(t, func(month MailYearMonth) []*indexPendingDocument {
		return []*indexPendingDocument{testMailSearchDocument(t, 1, month, 1, "Plan", "the rollout window")}
	})
	source := mail.source
	// the mailbox as another device of the member's is served it, or as a search here lists it
	listed := func(served bool) *SearchScopeRepo {
		t.Helper()
		var seats map[Id]memberSearchMailboxSeat
		if served {
			seats = map[Id]memberSearchMailboxSeat{}
		}
		repos, err := source.repos(t.Context(), seats)
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(repos, func(repo *SearchScopeRepo) bool { return repo.RepoId == mail.mailboxId })
		if index < 0 || len(repos[index].Refs) != 1 || repos[index].Refs[0].RefId != mail.mainRefId {
			t.Fatalf("the mailbox and its main ref are not among %d repos", len(repos))
		}
		return repos[index]
	}
	if !listed(true).Refs[0].Unbuilt {
		t.Fatal("mail was served before its table was read")
	}
	if err := source.mailJoin().Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if listed(true).Refs[0].Unbuilt || listed(false).Refs[0].Unbuilt {
		t.Fatal("a table just read leaves the mailbox out")
	}
	mail.age()
	served := listed(true)
	if served.Refs[0].Unbuilt || !served.valid() {
		t.Fatal("the member's other devices are refused the mailbox once its table is old")
	}
	if !listed(false).Refs[0].Unbuilt {
		t.Fatal("a search here starts on a table past its age")
	}
	source.host.running.mail.Store((*MailClient)(nil))
	if served.valid() || !listed(true).Refs[0].Unbuilt {
		t.Fatal("the mailbox is served with no mail client to say what its flags are")
	}
}

// A search of the mail that is under way when its table grows old, or when the table is read again and is the same, gives
// its later pages, and still without the trash. Another device's change ends it once it is read.
func TestMemberSearchPagesMailPastItsTablesAge(t *testing.T) {
	const count, trashed = 6, 3
	mail := newTestMemberMailSearch(t, func(month MailYearMonth) []*indexPendingDocument {
		documents := []*indexPendingDocument{}
		for n := range count {
			documents = append(documents, testMailSearchDocument(t, n+1, month, uint64(n+1), "the harbor invoice", "attached"))
		}
		return documents
	})
	source, state := mail.source, mail.net.log.State()
	testMailFlag(t, mail.mailbox, 1, &MailFlagChange{Month: mail.month, MessageId: testMailId(trashed), Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true})
	if err := source.mailJoin().Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	engine, err := NewSearchEngine(&SearchEngineArgs{
		Settings: mail.world.cache.settings, Cache: mail.world.cache.cache, Sync: mail.world.sync, Scope: source, Join: source,
		Gkm: &evsTestReadGkm{newest: 1}, Clock: mail.world.cache.clock, Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	request := &SearchRequest{Text: "invoice", Repos: []Id{mail.mailboxId}, Scope: SearchLatest, PageSize: 1}
	stream, err := engine.Search(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	// what an indexer answers the same search is judged by the same table
	path := func(n uint64) string { return MailMessagePath(mail.month, testMailId(n)) }
	scopes := map[Id]func() bool{}
	accepts := func(n uint64) bool {
		accept := source.remoteRowsFor(t.Context(), state, mail.mailboxId, request, scopes)
		return accept != nil && accept(SearchHit{
			Repo: mail.mailboxId, Ref: mail.mainRefId, Version: 1, Time: time.UnixMilli(state.timeMs), Path: path(n), DocKind: int(IndexDocMail),
		})
	}
	given := map[string]bool{}
	next := func(when string) {
		t.Helper()
		for {
			page, progress, done, err := stream.Next()
			if err != nil {
				t.Fatalf("the page %s: %v", when, err)
			}
			for _, hit := range page {
				given[hit.Path] = true
			}
			if 0 < len(page) {
				return
			}
			if done {
				t.Fatalf("no page %s: %+v", when, progress)
			}
		}
	}
	next("while the table is new")
	mail.age()
	next("once the table is old")
	if !accepts(1) || accepts(trashed) {
		t.Fatal("an indexer's answer is not judged by a table that is only old")
	}
	reads := mail.mailbox.readCount
	if err := source.mailJoin().Sync(t.Context()); err != nil || mail.mailbox.readCount == reads {
		t.Fatalf("the old table was not read again: %v", err)
	}
	next("once the table is read again")
	if len(given) != 3 || given[path(trashed)] || !scopes[mail.mailboxId]() {
		t.Fatalf("the search gave %v", given)
	}

	testMailFlag(t, mail.mailbox, 2, &MailFlagChange{Month: mail.month, MessageId: testMailId(1), Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true})
	mail.age()
	if err := source.mailJoin().Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := stream.Next(); !errors.Is(err, ErrSearchCursorExpired) || scopes[mail.mailboxId]() {
		t.Fatalf("a changed flag did not end the search: %v", err)
	}
	if accepts(1) {
		t.Fatal("a message put into the trash is taken from an indexer")
	}
}

// The member source scans a mailbox as mail, by what its table lists, though a mailbox is of a record class too: with no
// index of it, a search that names it would leave it out whole otherwise.
func TestMemberSearchScansAMailboxAsMail(t *testing.T) {
	net := newTestConfigNet(t)
	_, laptop := net.consentedMember("dana")
	keys, generations := gkmTestLadder(t, newGkmTestSigner("a mailbox without an index"))
	mailboxId := keys[0].RepoId()
	net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: mailboxId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
	})
	source, _ := newTestMemberReposOf(t, net, laptop, testConfigId("directory repo"))
	running := source.host.running
	held, err := (&gkmHeldGeneration{generation: generations[0], key: keys[0]}).encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := running.instance.secrets(net.networkId, gkmUpkeepSecretsNamespace).Put(gkmGenerationRecordName(mailboxId, 1), held); err != nil {
		t.Fatal(err)
	}
	refKey, err := NewEvsRefKey(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	mainRefId, err := EvsRefId(refKey, EvsMainRefName)
	if err != nil {
		t.Fatal(err)
	}
	month, mailbox := MailYearMonth(202611), newMailTestStore()
	testMailAppend(t, mailbox, testMailSearchEntry(1, testMailDayMillis(month, 1), 0, ""))
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(laptop.sidecarId, nil, nil, nil)
	if err := engine.Install(acl, nil); err != nil {
		t.Fatal(err)
	}
	running.mail.Store(&MailClient{
		networkId: net.networkId, sidecarId: laptop.sidecarId, clock: running.clock, settings: DefaultMailSettings(),
		views:   map[Id]*MailView{mailboxId: NewMailView(&MailViewArgs{MailboxId: mailboxId, Mailbox: mailbox, Settings: DefaultMailStoreSettings()})},
		binding: &MailBinding{Evs: source.evs, Engine: engine},
	})
	if view, err := source.scan(t.Context(), mailboxId, mainRefId); err != nil || view != nil {
		t.Fatalf("a mailbox whose table was never read is scanned: %+v, %v", view, err)
	}
	if err := source.mailJoin().Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	view, err := source.scan(t.Context(), mailboxId, mainRefId)
	if err != nil || view == nil {
		t.Fatalf("the mailbox's scan: %+v, %v", view, err)
	}
	scan, ok := view.Source.(*memberFileSearchScan)
	if !ok || len(scan.documents) != 1 || scan.documents[0].Kind != IndexDocMail || string(scan.documents[0].Name) != MailMessagePath(month, testMailId(1)) {
		t.Fatalf("the mailbox's scan reads %+v", view.Source)
	}
	if view.leftOut == nil || *view.leftOut != (SearchLeftOut{Text: true}) {
		t.Fatalf("the mailbox's scan left out %+v", view.leftOut)
	}
}
