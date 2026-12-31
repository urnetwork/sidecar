//go:build !ios_extension && !sidecar_http

// The clash rows (storage-migrate-clash; §11.12's clash rows, D-UI-5, D-UI-6, D-TEST-20; FS-133 on T2 beside
// sidecartest/fault/fs133.go): detection in D-UI-5's order with each kind's choices, keep both absent for singletons
// and refused by ResolveClash (the call `ur storage migrate --resolve` and Migrations().Resolve make) and by Resolve,
// a kill between a choice and its effect keeping the choice, a refused merge reopening its clash with the source back
// to active, keep both's rename before its place, and the same-id cases over two stand-in stores whose chains agree
// through a common head: the source extending the destination moves its later versions alone, a prefix moves
// nothing, a diverged repo clashes offering merge or skip, and one the destination moved meanwhile reopens diverged.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One store of the clash tests: the lifecycle and listing routes a run calls, each repo's state as its move route
// leaves it and every call in order, and a stand-in evs behind them where a test reads or writes a repo.
type storageClashTestStore struct {
	evs http.Handler

	stateLock sync.Mutex
	sizes     map[string]uint64
	states    map[string]protocol.EvsRepoState
	// repos whose refs answer NOT_FOUND, as a store holding none does
	missing map[string]bool
	calls   []string
	// the ident of each cut a protected move made
	cuts map[string]Id
	// the refusal of a repo's list, and of its activation, for a store that refuses them
	unlisted   map[string]protocol.EvsRefusalCode
	unfinished map[string]protocol.EvsRefusalCode
}

func newStorageClashTestStore(evs http.Handler) *storageClashTestStore {
	return &storageClashTestStore{evs: evs, sizes: map[string]uint64{}, states: map[string]protocol.EvsRepoState{}, missing: map[string]bool{}, cuts: map[string]Id{}}
}

func (self *storageClashTestStore) record(repo string, call string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, repo+" "+call)
}

// The calls naming repoId, in order.
func (self *storageClashTestStore) callsOf(repoId Id) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []string{}
	for _, call := range self.calls {
		if rest, ok := strings.CutPrefix(call, evsUrlId(repoId)+" "); ok {
			calls = append(calls, rest)
		}
	}
	return calls
}

// Every move call, of any repo.
func (self *storageClashTestStore) moves() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	moves := []string{}
	for _, call := range self.calls {
		if strings.Contains(call, " move ") {
			moves = append(moves, call)
		}
	}
	return moves
}

func (self *storageClashTestStore) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	rest, _ := strings.CutPrefix(request.URL.Path, "/evs/v1/repos/")
	repo, route, _ := strings.Cut(rest, "/")
	self.stateLock.Lock()
	size, missing := self.sizes[repo], self.missing[repo]
	refusal := self.unlisted[repo]
	if route == "activate" {
		if refusal = self.unfinished[repo]; refusal == 0 {
			delete(self.unlisted, repo)
		}
	}
	self.stateLock.Unlock()
	switch {
	case refusal != 0 && (request.Method == http.MethodGet && route == "objects" || request.Method == http.MethodPost && route == "activate"):
		status := http.StatusConflict
		if refusal == protocol.EvsRefusalCode_EVS_REFUSAL_INVALID {
			status = http.StatusForbidden
		}
		evsTestRefuse(writer, &evsTestRefusal{status: status, reply: &protocol.EvsRefusalReply{Code: refusal}})
	case request.Method == http.MethodGet && route == "objects":
		reply := &protocol.EvsObjectsReply{}
		if size != 0 {
			reply.Objects = append(reply.Objects, &protocol.EvsListedObject{Key: "objects/" + repo, ByteCount: size})
		}
		body, _ := proto.Marshal(reply)
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	case request.Method == http.MethodPost && route == "move":
		body, _ := io.ReadAll(request.Body)
		move := &protocol.EvsMoveRequest{}
		if err := proto.Unmarshal(body, move); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		self.record(repo, "move "+move.GetTo().String())
		self.stateLock.Lock()
		self.states[repo] = move.GetTo()
		self.stateLock.Unlock()
		writer.WriteHeader(http.StatusOK)
	case request.Method == http.MethodPost && route == "move/migration":
		self.serveProtectedMove(writer, request, repo)
	case request.Method == http.MethodPut && route == "":
		self.record(repo, "place")
		writer.WriteHeader(http.StatusOK)
	case request.Method == http.MethodPost && route == "activate":
		self.record(repo, "activate")
		writer.WriteHeader(http.StatusOK)
	case missing:
		evsTestRefuse(writer, &evsTestRefusal{
			status: http.StatusNotFound, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND},
		})
	case self.evs != nil:
		self.evs.ServeHTTP(writer, request)
	case request.Method == http.MethodGet && route == "refs":
		// a repo with nothing in it
		body, _ := proto.Marshal(&protocol.EvsRefsReply{Format: 1, All: true})
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

// A merge's own move of its source: the cut it names, or a new one, kept until the repo is active again.
func (self *storageClashTestStore) serveProtectedMove(writer http.ResponseWriter, request *http.Request, repo string) {
	body, _ := io.ReadAll(request.Body)
	move := &protocol.EvsMoveRequest{}
	if err := proto.Unmarshal(body, move); err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	self.record(repo, "protected move "+move.GetTo().String())
	self.stateLock.Lock()
	self.states[repo] = move.GetTo()
	cut, held := self.cuts[repo]
	if !held {
		cut = NewId()
		self.cuts[repo] = cut
	}
	self.stateLock.Unlock()
	repoId, _ := hex.DecodeString(repo)
	reply, _ := proto.Marshal(&protocol.EvsRepoObject{
		RepoId: repoId, State: move.GetTo(), MovedTo: move.GetMovedTo(), MigrationId: move.GetMigrationId(),
		MigrationSourceCut: cut.Bytes(),
	})
	writer.WriteHeader(http.StatusOK)
	writer.Write(reply)
}

// A config writer's seam that reads two fixed configs and records what it signs.
type storageClashTestConfig struct {
	stateLock sync.Mutex
	configs   map[Id]*StorageConfigState
	signed    []*StorageConfigState
	// another writer's save, which lands once between a plan's reads and whatever the merge does next
	meanwhile func()
	readCount int
}

func (self *storageClashTestConfig) ReadConfig(ctx context.Context, repo *EvsRepo, maxByteCount int64) (*StorageConfigState, error) {
	if self.meanwhile != nil {
		if self.readCount += 1; 2 < self.readCount {
			// the plan has read both configs
			self.landMeanwhile()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if config := self.configs[repo.repoId]; config != nil {
		if maxByteCount < int64(len(config.Policy)) {
			return nil, fmt.Errorf("%w: a policy past its bound", ErrStorageMergeRefused)
		}
		return config, nil
	}
	return &StorageConfigState{Policy: []byte("{}")}, nil
}

// Lands the other writer's save that waits, if any.
func (self *storageClashTestConfig) landMeanwhile() {
	if meanwhile := self.meanwhile; meanwhile != nil {
		self.meanwhile, self.readCount = nil, 0
		meanwhile()
	}
}

// Records what it signs, and makes it the destination's config, as the config writer's save would, over held alone. Nil for
// held and policy leaves the policy as it stands (StorageConfigMergeSeam).
func (self *storageClashTestConfig) SignConfig(ctx context.Context, destination *EvsRepo, held []byte, policy []byte, names []*StorageConfigName) error {
	self.landMeanwhile()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// as the config writer's: names alone go over whatever policy stands
	if config := self.configs[destination.repoId]; config != nil && !bytes.Equal(held, policy) && !bytes.Equal(config.Policy, held) {
		return errors.Join(errStorageMigrateSourcePending, ErrAclSaveStale)
	}
	self.signed = append(self.signed, &StorageConfigState{Policy: bytes.Clone(policy), Names: slices.Clone(names)})
	next := &StorageConfigState{Policy: bytes.Clone(policy)}
	if held := self.configs[destination.repoId]; held != nil {
		next.Names = slices.Clone(held.Names)
		if policy == nil {
			// the policy left as it stands
			next.Policy = bytes.Clone(held.Policy)
		}
	}
	next.Names = append(next.Names, names...)
	self.configs[destination.repoId] = next
	return nil
}

// The clash tests' world: an engine over a source island, Pixel, and the hosted store, each a test store, and the
// mover's records, which outlive an engine as a restarted device's do.
type storageClashTest struct {
	t                 *testing.T
	records           SidecarStore
	source            *storageClashTestStore
	destination       *storageClashTestStore
	sourceClient      *EvsClient
	destinationClient *EvsClient
	// the destination's repos, as its Repos function answers them
	held  []*SidecarMigrationRepo
	repos []*SidecarMigrationRepo
	// the engine's merges, nil for the process's, and its config writer's seam
	merges *StorageMergeRegistry
	config StorageConfigMergeSeam
	rename bool
	// each store's mailcfg reader
	mailConfig StorageMigrationMailConfigFunction
	// An independent inventory and transfer check for the two real signed test histories.
	checkListenerData func(context.Context, Id, *SidecarMigrationRepo, Id, storageMigrateRoute) error
	// what the rename seam was given, in order
	renamed []string
	// the Groups hook's answer for a repo, nil for none
	groups func(repoId Id) error
	// a barrier to kill at once, and what runs at the detection's barrier
	kill     StorageMigrateBarrier
	detected func()
	reason   SidecarMigrationReason
	exported int64

	migrationId Id
	pixel       Id
}

func newStorageClashTest(t *testing.T) *storageClashTest {
	test := &storageClashTest{
		t: t, records: newEvsTestStore(t), source: newStorageClashTestStore(nil), destination: newStorageClashTestStore(nil),
		reason: SidecarMigrationUpgrade, migrationId: evsTestId("clash migration"), pixel: evsTestId("pixel"),
	}
	test.sourceClient = newEvsTestClient(t, test.source, newEvsTestStore(t)).client
	test.destinationClient = newEvsTestClient(t, test.destination, newEvsTestStore(t)).client
	return test
}

// A repo of the source's, its listed size size.
func (self *storageClashTest) sourceRepo(label string, kind protocol.RepoKind, name string, size uint64) *SidecarMigrationRepo {
	repo := &SidecarMigrationRepo{RepoId: evsTestId("source " + label), Kind: kind, Name: name, Admin: true}
	self.source.sizes[evsUrlId(repo.RepoId)] = size
	self.repos = append(self.repos, repo)
	return repo
}

// A repo of the destination's.
func (self *storageClashTest) heldRepo(label string, kind protocol.RepoKind, name string) *SidecarMigrationRepo {
	repo := &SidecarMigrationRepo{RepoId: evsTestId("destination " + label), Kind: kind, Name: name}
	self.held = append(self.held, repo)
	return repo
}

// An engine over the test's records, as a restarted device's: the same records, the same stores.
func (self *storageClashTest) engine() *StorageMigrationEngine {
	self.t.Helper()
	args := &StorageMigrationEngineArgs{
		Store: self.records,
		Client: func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
			if ref.Mode == StorageModeHosted {
				return self.destinationClient, nil
			}
			return self.sourceClient, nil
		},
		Repos: func(ctx context.Context, ref StorageStoreRef) ([]*SidecarMigrationRepo, error) {
			if ref.Mode != StorageModeHosted {
				return nil, errors.New("only the destination's repos are asked")
			}
			return self.held, nil
		},
		Groups: func(ctx context.Context, migrationId Id, source StorageStoreRef, destination StorageStoreRef, repoId Id) error {
			if self.groups != nil {
				return self.groups(repoId)
			}
			return nil
		},
		Barrier: func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error {
			if barrier == StorageMigrateBarrierDetect && self.detected != nil {
				self.detected()
			}
			if barrier == self.kill {
				self.kill = ""
				return StorageMigrateKill(barrier)
			}
			return nil
		},
		Merges:     self.merges,
		Config:     self.config,
		MailConfig: self.mailConfig,
	}
	if self.rename {
		args.Rename = func(ctx context.Context, migrationId Id, destination StorageStoreRef, repoId Id, name string) error {
			self.renamed = append(self.renamed, name)
			self.destination.record(evsUrlId(repoId), "rename "+name)
			return nil
		}
	}
	engine, err := NewStorageMigrationEngine(args)
	if err != nil {
		self.t.Fatal(err)
	}
	engine.openListenerStores = func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef) (*storageMigrationListenerStores, error) {
		if source.Mode != StorageModeIsland || storageMigrateHolder(source) != self.pixel || destination.Mode != StorageModeHosted {
			return nil, errors.New("unexpected listener store selection")
		}
		return &storageMigrationListenerStores{
			source: self.sourceClient, destination: self.destinationClient,
			refresh:   func(ctx context.Context) error { return ctx.Err() },
			repos:     func(context.Context) ([]*SidecarMigrationRepo, error) { return self.held, nil },
			close:     func() {},
			checkData: self.checkListenerData,
		}, nil
	}
	return engine
}

// Proposes the source's repos moved up to the hosted store.
func (self *storageClashTest) propose(engine *StorageMigrationEngine) {
	self.t.Helper()
	pixel := self.pixel
	_, err := engine.Propose(self.t.Context(), &StorageMigrationProposal{
		MigrationId: self.migrationId, Reason: self.reason, SourceExportMillis: self.exported,
		Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &pixel, Name: "Pixel"},
		Destinations: []StorageStoreRef{{Mode: StorageModeHosted}},
		Repos:        self.repos,
	})
	if err != nil {
		self.t.Fatal(err)
	}
}

// Starts the proposed migration into the hosted store, requiring its detection to stop it at a clash.
func (self *storageClashTest) startClashed(engine *StorageMigrationEngine) *SidecarMigration {
	self.t.Helper()
	migration, err := engine.Start(self.t.Context(), self.migrationId, Id{}, SidecarActConfirmed)
	if !errors.Is(err, ErrStorageClashOpen) || migration.State != SidecarMigrationClashed {
		self.t.Fatalf("the start: %v, %v", migration, err)
	}
	return migration
}

// The migration's clash of repo, failing where it has none.
func storageClashTestClashOf(t *testing.T, migration *SidecarMigration, repo *SidecarMigrationRepo) *SidecarMigrationClash {
	t.Helper()
	clash := migration.clashOfRepo(repo.RepoId)
	if clash == nil {
		t.Fatalf("no clash of %s", repo.Name)
	}
	return clash
}

// The migration's record of repo.
func storageClashTestRepoOf(t *testing.T, migration *SidecarMigration, repo *SidecarMigrationRepo) *SidecarMigrationRepo {
	t.Helper()
	recorded := migration.repo(repo.RepoId)
	if recorded == nil {
		t.Fatalf("no record of %s", repo.Name)
	}
	return recorded
}

// D-UI-5's order and each kind's choices: settings, addresses, mail, then the rest largest first; a singleton offers
// merge and skip where its kind has a merge, skip alone where it has none; a named repo keeps both as "<name>
// (Pixel)"; a kind with no merge offers keep both and skip; nothing moves while a clash waits.
func TestStorageMigrateClashDetectsEachMeetingInTheWizardsOrder(t *testing.T) {
	test := newStorageClashTest(t)
	test.rename = true
	test.config = &storageClashTestConfig{configs: map[Id]*StorageConfigState{}}
	owner := evsTestId("owner")
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 2000)
	ledger := test.sourceRepo("ledger", protocol.RepoKind_REPO_KIND_RECORD, "ledger", 1000)
	vault := test.sourceRepo("vault", protocol.RepoKind_REPO_KIND_VAULT, "", 100)
	vault.OwnerId = &owner
	agents := test.sourceRepo("agents", protocol.RepoKind_REPO_KIND_AGENTS, "", 500)
	agents.OwnerId = &owner
	mailbox := test.sourceRepo("mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, "", 9000)
	mailbox.Address = "Sam@Example.com"
	drafts := test.sourceRepo("drafts", protocol.RepoKind_REPO_KIND_GENERAL, "drafts", 7000)
	photos := test.sourceRepo("photos", protocol.RepoKind_REPO_KIND_GENERAL, "photos", 3000)
	mailcfg := test.sourceRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "", 10)
	config := test.sourceRepo("config", protocol.RepoKind_REPO_KIND_CONFIG, "", 10)
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	test.heldRepo("ledger", protocol.RepoKind_REPO_KIND_RECORD, "ledger")
	test.heldRepo("vault", protocol.RepoKind_REPO_KIND_VAULT, "").OwnerId = &owner
	test.heldRepo("agents", protocol.RepoKind_REPO_KIND_AGENTS, "").OwnerId = &owner
	test.heldRepo("mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, "").Address = "sam@example.com"
	test.heldRepo("photos", protocol.RepoKind_REPO_KIND_GENERAL, "photos")
	test.heldRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "")
	test.heldRepo("config", protocol.RepoKind_REPO_KIND_CONFIG, "")
	// the same name in another kind meets nothing
	test.heldRepo("drafts", protocol.RepoKind_REPO_KIND_RECORD, "drafts")
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)

	keepBoth, merge, skip := SidecarMigrationKeepBoth, SidecarMigrationMerge, SidecarMigrationSkip
	want := []struct {
		repo     *SidecarMigrationRepo
		reason   string
		choices  []SidecarMigrationResolution
		keptName string
	}{
		{repo: config, reason: SidecarMigrationClashSingleton, choices: []SidecarMigrationResolution{merge, skip}},
		{repo: mailcfg, reason: SidecarMigrationClashSingleton, choices: []SidecarMigrationResolution{merge, skip}},
		// the mail merge's union (mail_merge.go)
		{repo: mailbox, reason: SidecarMigrationClashSingleton, choices: []SidecarMigrationResolution{merge, skip}},
		{repo: photos, reason: SidecarMigrationClashName, choices: []SidecarMigrationResolution{keepBoth, merge, skip}, keptName: "photos (Pixel)"},
		{repo: notes, reason: SidecarMigrationClashName, choices: []SidecarMigrationResolution{keepBoth, merge, skip}, keptName: "notes (Pixel)"},
		{repo: ledger, reason: SidecarMigrationClashName, choices: []SidecarMigrationResolution{keepBoth, skip}, keptName: "ledger (Pixel)"},
		{repo: agents, reason: SidecarMigrationClashSingleton, choices: []SidecarMigrationResolution{merge, skip}},
		{repo: vault, reason: SidecarMigrationClashSingleton, choices: []SidecarMigrationResolution{skip}},
	}
	if len(migration.Clashes) != len(want) {
		t.Fatalf("%d clashes, wanted %d", len(migration.Clashes), len(want))
	}
	for i, wanted := range want {
		clash := storageClashTestClashOf(t, migration, wanted.repo)
		if clash.Order != i+1 || clash.Reason != wanted.reason || !slices.Equal(clash.Choices, wanted.choices) || clash.KeepBothName != wanted.keptName {
			t.Errorf("%s's clash: order %d, %s, %v, %q", wanted.repo.RepoId, clash.Order, clash.Reason, clash.Choices, clash.KeepBothName)
		}
		clashId := storageMigrateClashId(test.migrationId, wanted.repo.RepoId)
		recorded := storageClashTestRepoOf(t, migration, wanted.repo)
		if clash.ClashId == nil || *clash.ClashId != clashId || recorded.ClashId == nil || *recorded.ClashId != clashId || clash.Choice != "" {
			t.Errorf("%s's clash id %v, repo's %v", wanted.repo.RepoId, clash.ClashId, recorded.ClashId)
		}
	}
	if migration.clashOfRepo(drafts.RepoId) != nil {
		t.Error("a repo meeting nothing clashed")
	}
	// nothing moved, and a start again finds the clashes waiting
	if moves := test.source.moves(); len(moves) != 0 {
		t.Fatalf("moves while clashes wait: %v", moves)
	}
	if _, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed); !errors.Is(err, ErrStorageClashOpen) {
		t.Fatalf("a start again: %v", err)
	}
	if _, err := engine.Resume(t.Context(), test.migrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageClashOpen) {
		t.Fatalf("a resume: %v", err)
	}
}

// The repo rows that the stand-in EVS clients hold in their verified config.
type storageClashTestRepoRows struct {
	evsTestConfig
	rows map[Id]*protocol.AclRepo
}

// The row of the requested repo alone.
func (self *storageClashTestRepoRows) Repo(repoId Id) *protocol.AclRepo {
	return self.rows[repoId]
}

// A listener view whose device's consent and effective repo rights can change independently on each store.
type storageClashTestListenerView struct {
	GkmAuthView
	fixture *aclTestFixture
}

func (self *storageClashTestListenerView) Acl() (*AclState, error) {
	return NewAclState(self.fixture.rows, self.fixture.view)
}

// Keep the client's own ID on both stores. As in aclTestFixture.invitedDevice, an admin signed
// the member's first admission. Only the source makes this device a config writer.
func storageClashTestListenerAcl(client *EvsClient, repoId Id, admin bool) {
	fixture := newAclTestFixture()
	id := client.args.Identity().SidecarId
	role := bridge.MemberRole_MEMBER_ROLE_MEMBER
	if admin {
		role = bridge.MemberRole_MEMBER_ROLE_ADMIN
	}
	fixture.view.sidecars[id] = &AclSidecar{
		MemberId: fixture.member(role),
		Row: &bridge.SidecarRow{
			SidecarId: id.Bytes(), AdmittedAt: fixture.next(),
			AdmissionSigners: [][]byte{evsTestId("listener inviter").Bytes()},
			Capabilities:     uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED),
		},
	}
	fixture.view.configWriters[id] = admin
	fixture.rows.Repos = []*protocol.AclRepo{{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_LISTENERS}}
	view := &storageClashTestListenerView{GkmAuthView: client.args.Config(), fixture: fixture}
	client.args.Config = func() GkmAuthView { return view }
}

// Installs two independent sets of verified repo rows, with the inboxes designated by groupIds.
func storageClashTestInboxRows(test *storageClashTest, groupIds ...Id) {
	for client, repos := range map[*EvsClient][]*SidecarMigrationRepo{test.sourceClient: test.repos, test.destinationClient: test.held} {
		rows := &storageClashTestRepoRows{rows: map[Id]*protocol.AclRepo{}}
		for _, repo := range repos {
			row := &protocol.AclRepo{RepoId: repo.RepoId.Bytes(), Kind: repo.Kind}
			if slices.Contains(groupIds, repo.RepoId) {
				row.Inbox = protocol.RepoInbox_REPO_INBOX_GROUP
			}
			rows.rows[repo.RepoId] = row
		}
		client.args.Config = func() GkmAuthView { return rows }
		for _, repo := range repos {
			if repo.Kind == protocol.RepoKind_REPO_KIND_LISTENERS {
				storageClashTestListenerAcl(client, repo.RepoId, client == test.sourceClient)
			}
		}
	}
}

// A mailcfg with one address and the signer the EVS history reports for its creation.
func storageClashTestGroupMailcfg(t *testing.T, address string, repoId Id, kind protocol.MailAddressKind, signer Id) *MailConfig {
	t.Helper()
	store, authority := newMailConfigTestWorld(t)
	content := testMailConfigAddressBytes(t, kind, repoId, testMailConfigPhoneId)
	store.commit(testMailConfigAddressPath(t, address), signer, content)
	return newMailConfigTestDevice(t, store, authority, testMailConfigPhoneId, nil).config
}

// Two signed group inboxes of different IDs and display names match the canonical address across their own stores.
func TestStorageMigrateClashMatchesVerifiedGroupByAddress(t *testing.T) {
	const address = "team@acme.root.example"
	test := newStorageClashTest(t)
	test.rename = true
	general := protocol.RepoKind_REPO_KIND_GENERAL
	source := test.sourceRepo("group", general, "project inbox", 10)
	source.Address = "TEAM@Widgets.Root.Example"
	destination := test.heldRepo("group", general, "another display name")
	files := test.sourceRepo("files", general, "notes", 1000)
	test.heldRepo("files", general, "notes")
	storageClashTestInboxRows(test, source.RepoId, destination.RepoId)
	cfg := map[*EvsClient]*MailConfig{
		test.sourceClient: storageClashTestGroupMailcfg(t, address, source.RepoId,
			protocol.MailAddressKind_MAIL_ADDRESS_GROUP, testMailConfigPhoneId),
		test.destinationClient: storageClashTestGroupMailcfg(t, address, destination.RepoId,
			protocol.MailAddressKind_MAIL_ADDRESS_GROUP, testMailConfigPhoneId),
	}
	test.mailConfig = func(ctx context.Context, ref StorageStoreRef, client *EvsClient, address string) (*MailConfig, error) {
		return cfg[client], nil
	}
	test.merges = StorageMerges()
	mailMerges := 0
	test.merges.Register(protocol.RepoKind_REPO_KIND_MAILBOX, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		mailMerges++
		if args.Kind != general || args.GroupAddress != address || args.Source.RepoId() != source.RepoId ||
			args.Destination.RepoId() != destination.RepoId || args.Source.Client() != test.sourceClient ||
			args.Destination.Client() != test.destinationClient {
			t.Errorf("wrong arguments to the mailbox merge: %+v", args)
		}
		return &StorageMergeResult{}, nil
	})
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	group := storageClashTestClashOf(t, migration, source)
	if group.Reason != SidecarMigrationClashSingleton || group.Order != 1 ||
		group.Kind != protocol.RepoKind_REPO_KIND_MAILBOX || group.WithRepoId == nil || *group.WithRepoId != destination.RepoId ||
		!slices.Equal(group.Choices, []SidecarMigrationResolution{SidecarMigrationMerge, SidecarMigrationSkip}) {
		t.Fatalf("the group clash: %+v", group)
	}
	if stored := storageClashTestRepoOf(t, migration, source); stored.Kind != general || stored.GroupAddress != address {
		t.Fatalf("the group repo: %+v", stored)
	}
	choice := string(SidecarMigrationKeepBoth)
	if _, err := engine.ResolveClash(t.Context(), *group.ClashId, choice, SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("keep both of a group inbox: %v", err)
	}
	fileClash := storageClashTestClashOf(t, migration, files)
	if _, err := engine.ResolveClash(t.Context(), *fileClash.ClashId, string(SidecarMigrationSkip), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	test.kill = StorageMigrateBarrierResolve
	if _, err := engine.ResolveClash(t.Context(), *group.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
		t.Fatalf("persisting the choice before a restart: %v", err)
	}
	done, err := test.engine().Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || mailMerges != 1 {
		t.Fatalf("resuming the group merge: %v, %v, mailbox merge called %d times", done, err, mailMerges)
	}
}

// A catalog address cannot bind a group without the correct signed address record in both stores.
func TestStorageMigrateClashRefusesUnverifiedGroupAddresses(t *testing.T) {
	const address = "team@acme.root.example"
	group := protocol.MailAddressKind_MAIL_ADDRESS_GROUP
	for _, invalid := range []string{"missing mailcfg", "different group", "personal address", "different creator"} {
		test := newStorageClashTest(t)
		source := test.sourceRepo("group", protocol.RepoKind_REPO_KIND_GENERAL, "inbox", 10)
		source.Address = address
		destination := test.heldRepo("group", protocol.RepoKind_REPO_KIND_GENERAL, "inbox")
		destination.Address = address
		storageClashTestInboxRows(test, source.RepoId, destination.RepoId)
		linked, kind, signer := destination.RepoId, group, testMailConfigPhoneId
		switch invalid {
		case "different group":
			linked = evsTestId("a different group inbox")
		case "personal address":
			kind = protocol.MailAddressKind_MAIL_ADDRESS_ID
		case "different creator":
			signer = testMailConfigOtherId
		}
		cfg := map[*EvsClient]*MailConfig{
			test.sourceClient:      storageClashTestGroupMailcfg(t, address, source.RepoId, group, testMailConfigPhoneId),
			test.destinationClient: storageClashTestGroupMailcfg(t, address, linked, kind, signer),
		}
		if invalid == "missing mailcfg" {
			delete(cfg, test.destinationClient)
		}
		test.mailConfig = func(ctx context.Context, ref StorageStoreRef, client *EvsClient, address string) (*MailConfig, error) {
			return cfg[client], nil
		}
		engine := test.engine()
		test.propose(engine)
		if _, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationIncomplete) {
			t.Errorf("%s: detection returned %v", invalid, err)
		}
		if calls := test.source.moves(); len(calls) != 0 {
			t.Errorf("%s: source moved without a verified binding: %v", invalid, calls)
		}
	}
}

// A group with no catalog hint can be found from one proved address, but two proved addresses are ambiguous.
func TestStorageMigrateClashDiscoversUniqueSignedGroupAddress(t *testing.T) {
	const address = "team@acme.root.example"
	store, authority := newMailConfigTestWorld(t)
	kind := protocol.MailAddressKind_MAIL_ADDRESS_GROUP
	creator := testMailConfigPhoneId
	content := testMailConfigAddressBytes(t, kind, testMailConfigGroupId, creator)
	store.commit(testMailConfigAddressPath(t, address), creator, content)
	store.commit("addr/wrong/misfiled@acme.root.example", creator, content)
	other := testMailConfigAddressBytes(t, kind, testMailConfigMailboxId, creator)
	store.commit(testMailConfigAddressPath(t, "different@acme.root.example"), creator, other)
	config := newMailConfigTestDevice(t, store, authority, creator, nil).config
	if got, err := storageMigrateGroupAddress(t.Context(), config, testMailConfigGroupId, ""); err != nil || got != address {
		t.Fatalf("the discovered address: %q, %v", got, err)
	}
	store.commit(testMailConfigAddressPath(t, "also-team@acme.root.example"), creator, content)
	if _, err := storageMigrateGroupAddress(t.Context(), config, testMailConfigGroupId, ""); !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("two verified addresses: %v", err)
	}
}

// A destination binding that changes after detection restores the source and offers the merge again.
func TestStorageMigrateClashRechecksGroupAddressBeforeMerge(t *testing.T) {
	const address = "team@acme.root.example"
	test := newStorageClashTest(t)
	general := protocol.RepoKind_REPO_KIND_GENERAL
	source := test.sourceRepo("group", general, "source group", 10)
	destination := test.heldRepo("group", general, "destination group")
	source.Address, destination.Address = address, address
	storageClashTestInboxRows(test, source.RepoId, destination.RepoId)
	group := protocol.MailAddressKind_MAIL_ADDRESS_GROUP
	destinationConfig := storageClashTestGroupMailcfg(t, address, destination.RepoId, group, testMailConfigPhoneId)
	cfg := map[*EvsClient]*MailConfig{
		test.sourceClient:      storageClashTestGroupMailcfg(t, address, source.RepoId, group, testMailConfigPhoneId),
		test.destinationClient: destinationConfig,
	}
	test.mailConfig = func(ctx context.Context, ref StorageStoreRef, client *EvsClient, address string) (*MailConfig, error) {
		return cfg[client], nil
	}
	test.merges = NewStorageMergeRegistry()
	merges := 0
	test.merges.Register(protocol.RepoKind_REPO_KIND_MAILBOX, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		merges++
		return &StorageMergeResult{}, nil
	})
	engine := test.engine()
	test.propose(engine)
	clash := storageClashTestClashOf(t, test.startClashed(engine), source)
	cfg[test.destinationClient] = storageClashTestGroupMailcfg(t, address, evsTestId("another group"), group, testMailConfigPhoneId)
	reopened, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || reopened.State != SidecarMigrationClashed || merges != 0 {
		t.Fatalf("the changed binding: %v, %v, %d merges", reopened, err, merges)
	}
	refused := storageClashTestClashOf(t, reopened, source)
	if refused.Choice != "" || !slices.Contains(refused.Choices, SidecarMigrationMerge) {
		t.Fatalf("the reopened clash: %+v", refused)
	}
	if calls := test.source.callsOf(source.RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_ACTIVE"}) {
		t.Fatalf("the source: %v", calls)
	}
	cfg[test.destinationClient] = destinationConfig
	done, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || merges != 1 {
		t.Fatalf("retrying the restored binding: %v, %v, %d merges", done, err, merges)
	}
}

// An ordinary GENERAL repo stays on the file merge despite catalog group claims or a group's shared display name.
func TestStorageMigrateClashKeepsOrdinaryGeneralOnFileMerge(t *testing.T) {
	test := newStorageClashTest(t)
	test.rename = true
	general := protocol.RepoKind_REPO_KIND_GENERAL
	source := test.sourceRepo("files", general, "notes", 10)
	source.Address = "team@acme.root.example"
	source.GroupAddress = source.Address
	files := test.heldRepo("files", general, "notes")
	files.GroupAddress = source.Address
	unrelatedGroup := test.heldRepo("inbox", general, "notes")
	storageClashTestInboxRows(test, unrelatedGroup.RepoId)
	test.mailConfig = func(ctx context.Context, ref StorageStoreRef, client *EvsClient, address string) (*MailConfig, error) {
		t.Error("a file repo requested mailcfg authentication")
		return nil, ErrMailNoConfig
	}
	test.merges = StorageMerges()
	fileMerges := 0
	test.merges.Register(general, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		fileMerges++
		if args.GroupAddress != "" || args.Destination.RepoId() != files.RepoId {
			t.Errorf("wrong arguments to the general merge: %+v", args)
		}
		return &StorageMergeResult{}, nil
	})
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	clash := storageClashTestClashOf(t, migration, source)
	want := []SidecarMigrationResolution{SidecarMigrationKeepBoth, SidecarMigrationMerge, SidecarMigrationSkip}
	if clash.Kind != general || clash.Reason != SidecarMigrationClashName || clash.WithRepoId == nil || *clash.WithRepoId != files.RepoId ||
		!slices.Equal(clash.Choices, want) {
		t.Fatalf("the general repo's clash: %+v", clash)
	}
	done, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || fileMerges != 1 {
		t.Fatalf("the general merge: %v, %v, file merge called %d times", done, err, fileMerges)
	}
}

// Keep both is offered to no singleton and refused for one by each call that answers, as by `--resolve`; an engine
// with no rename offers keep both to nothing, and one with no config writer's seam no config merge; an act that is
// not the person's confirmed one answers nothing.
func TestStorageMigrateClashRefusesKeepBothForASingleton(t *testing.T) {
	test := newStorageClashTest(t)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	config := test.sourceRepo("config", protocol.RepoKind_REPO_KIND_CONFIG, "", 10)
	mailcfg := test.sourceRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "", 10)
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	test.heldRepo("config", protocol.RepoKind_REPO_KIND_CONFIG, "")
	test.heldRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "")
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	merge, skip := SidecarMigrationMerge, SidecarMigrationSkip
	if choices := storageClashTestClashOf(t, migration, notes).Choices; !slices.Equal(choices, []SidecarMigrationResolution{merge, skip}) {
		t.Fatalf("with no rename, a name clash offers %v", choices)
	}
	if choices := storageClashTestClashOf(t, migration, config).Choices; !slices.Equal(choices, []SidecarMigrationResolution{skip}) {
		t.Fatalf("with no config writer's seam, the config offers %v", choices)
	}
	clash := storageClashTestClashOf(t, migration, mailcfg)
	if !slices.Equal(clash.Choices, []SidecarMigrationResolution{merge, skip}) {
		t.Fatalf("mailcfg offers %v", clash.Choices)
	}
	if _, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationKeepBoth), SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("keep both of a singleton by its clash: %v", err)
	}
	if _, err := engine.Resolve(t.Context(), test.migrationId, mailcfg.RepoId, SidecarMigrationKeepBoth, SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("keep both of a singleton by its repo: %v", err)
	}
	if _, err := engine.ResolveClash(t.Context(), *clash.ClashId, "rename", SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("a choice no clash offers: %v", err)
	}
	if _, err := engine.ResolveClash(t.Context(), evsTestId("no clash"), string(SidecarMigrationSkip), SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("a clash no migration holds: %v", err)
	}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed, 0} {
		if _, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationSkip), origin); !errors.Is(err, ErrStorageRefused) {
			t.Fatalf("an answer by %d: %v", origin, err)
		}
	}
	again, err := engine.Get(test.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	for _, clash := range again.Clashes {
		if clash.Choice != "" {
			t.Fatalf("a refused answer was recorded: %s", clash.Choice)
		}
	}
}

// A kill between a choice and its effect keeps the choice: a restarted engine finds it recorded and runs its effect,
// and another answer to the clash is refused; a kill after a merge's writes and before the source's free resumes to
// the free without merging again; a skip leaves its repo's source untouched.
func TestStorageMigrateClashKeepsAChoiceAcrossAKill(t *testing.T) {
	test := newStorageClashTest(t)
	merged := []*StorageMergeArgs{}
	test.merges = NewStorageMergeRegistry()
	test.merges.Register(protocol.RepoKind_REPO_KIND_GENERAL, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		merged = append(merged, args)
		return &StorageMergeResult{Written: 1}, nil
	})
	owner := evsTestId("owner")
	photos := test.sourceRepo("photos", protocol.RepoKind_REPO_KIND_GENERAL, "photos", 3000)
	vault := test.sourceRepo("vault", protocol.RepoKind_REPO_KIND_VAULT, "", 100)
	vault.OwnerId = &owner
	heldPhotos := test.heldRepo("photos", protocol.RepoKind_REPO_KIND_GENERAL, "photos")
	test.heldRepo("vault", protocol.RepoKind_REPO_KIND_VAULT, "").OwnerId = &owner
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	if answered, err := engine.Resolve(t.Context(), test.migrationId, vault.RepoId, SidecarMigrationSkip, SidecarActConfirmed); err != nil || answered.State != SidecarMigrationClashed {
		t.Fatalf("the vault's skip: %v, %v", answered, err)
	}
	photosClash := *storageClashTestClashOf(t, migration, photos).ClashId
	test.kill = StorageMigrateBarrierResolve
	if _, err := engine.ResolveClash(t.Context(), photosClash, string(SidecarMigrationMerge), SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
		t.Fatalf("the answer killed before its effect: %v", err)
	}
	if moves := test.source.moves(); len(moves) != 0 || len(merged) != 0 {
		t.Fatalf("an effect before the kill: %v, %d merges", moves, len(merged))
	}
	restarted := test.engine()
	recorded, err := restarted.Get(test.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	if storageClashTestClashOf(t, recorded, photos).Choice != SidecarMigrationMerge || storageClashTestClashOf(t, recorded, vault).Choice != SidecarMigrationSkip {
		t.Fatal("a choice was lost to the kill")
	}
	if _, err := restarted.ResolveClash(t.Context(), photosClash, string(SidecarMigrationSkip), SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("another answer after the first: %v", err)
	}
	// the effect, killed after the merge's writes and before the free
	test.kill = StorageMigrateBarrierMerge
	if _, err := restarted.Resume(t.Context(), test.migrationId, SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
		t.Fatalf("the run killed after its merge: %v", err)
	}
	done, err := test.engine().Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the resumed run: %v, %v", done, err)
	}
	if len(merged) != 1 {
		t.Fatalf("%d merges", len(merged))
	}
	args := merged[0]
	if args.Source.repoId != photos.RepoId || args.Destination.repoId != heldPhotos.RepoId || !args.KeepBoth || args.SourceLabel != "Pixel" ||
		args.Forks != nil || args.Targets[photos.RepoId] != heldPhotos.RepoId || args.Kind != protocol.RepoKind_REPO_KIND_GENERAL {
		t.Fatalf("the merge was given %+v", args)
	}
	if _, ok := args.Targets[vault.RepoId]; ok {
		t.Fatal("a skipped repo has a target")
	}
	if calls := test.source.callsOf(photos.RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_MOVED"}) {
		t.Fatalf("the merged repo's source: %v", calls)
	}
	if calls := test.source.callsOf(vault.RepoId); len(calls) != 0 {
		t.Fatalf("the skipped repo's source: %v", calls)
	}
	if storageClashTestRepoOf(t, done, photos).Step != SidecarMigrationStepFreed || storageClashTestRepoOf(t, done, vault).Step != SidecarMigrationStepSkipped {
		t.Fatalf("steps %s, %s", storageClashTestRepoOf(t, done, photos).Step, storageClashTestRepoOf(t, done, vault).Step)
	}
	if calls := test.destination.callsOf(heldPhotos.RepoId); len(calls) != 0 {
		t.Fatalf("the merge placed or moved the destination's repo: %v", calls)
	}
}

// A second answer cannot interleave with the first answer's durable checkpoint.
func TestStorageMigrateClashClaimsAnswerThroughCheckpoint(t *testing.T) {
	test := newStorageClashTest(t)
	repo := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	clashId := *storageClashTestClashOf(t, migration, repo).ClashId
	test.kill = StorageMigrateBarrierResolve
	barrier := engine.args.Barrier
	engine.args.Barrier = func(at StorageMigrateBarrier, migrationId Id, repoId Id) error {
		if at == StorageMigrateBarrierResolve {
			if _, err := engine.ResolveClash(t.Context(), clashId, string(SidecarMigrationMerge), SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationRunning) {
				t.Fatalf("a second answer while the first held the migration: %v", err)
			}
		}
		return barrier(at, migrationId, repoId)
	}
	if _, err := engine.ResolveClash(t.Context(), clashId, string(SidecarMigrationSkip), SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
		t.Fatalf("the answer interrupted after its checkpoint: %v", err)
	}
	done, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || done.repo(repo.RepoId).Step != SidecarMigrationStepSkipped {
		t.Fatalf("starting with the recorded answer: %v, %v", done, err)
	}
}

// A repo created in the source that never got its first key, as an app's when its device joins the destination right
// then, holds nothing to move: the others move without it, and a merge of it alone is done.
func TestStorageMigrateLeavesAnUnkeyedRepoOut(t *testing.T) {
	for _, alone := range []bool{false, true} {
		test := newStorageClashTest(t)
		unkeyed := []*SidecarMigrationRepo{
			test.sourceRepo("letters", protocol.RepoKind_REPO_KIND_GENERAL, "letters", 0),
			test.sourceRepo("drafts", protocol.RepoKind_REPO_KIND_GENERAL, "drafts", 0),
		}
		var notes *SidecarMigrationRepo
		if !alone {
			notes = test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
			test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
		}
		// its device never made the repo's group, so the creation can't be finished from here either
		test.source.unlisted, test.source.unfinished = map[string]protocol.EvsRefusalCode{}, map[string]protocol.EvsRefusalCode{}
		for _, repo := range unkeyed {
			test.source.unlisted[evsUrlId(repo.RepoId)] = protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING
			test.source.unfinished[evsUrlId(repo.RepoId)] = protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY
		}
		engine := test.engine()
		test.propose(engine)
		if alone {
			if done, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed); err != nil || done.State != SidecarMigrationDone || len(done.Repos) != 0 {
				t.Fatalf("a merge of unkeyed repos alone: %v, %v", done, err)
			}
			continue
		}
		migration := test.startClashed(engine)
		if len(migration.Repos) != 1 || migration.Repos[0].RepoId != notes.RepoId {
			t.Fatalf("the merge names %d repos beside the one that holds something", len(migration.Repos)-1)
		}
		done, err := engine.ResolveClash(t.Context(), *storageClashTestClashOf(t, migration, notes).ClashId, string(SidecarMigrationSkip), SidecarActConfirmed)
		if err != nil || done.State != SidecarMigrationDone {
			t.Fatalf("the merge beside unkeyed repos: %v, %v", done, err)
		}
	}
}

// A repo whose creation the log took and whose store never did, as when its device was killed between the two, holds
// nothing: a whole move goes on without it, and takes it after all where its device reached the old store meanwhile.
// One this device has read before is lost at its store, and stops the move.
func TestStorageMigrateWholeGoesOnPastARepoItsStoreNeverHeld(t *testing.T) {
	test := newStorageClashTest(t)
	unplaced := test.sourceRepo("listeners", protocol.RepoKind_REPO_KIND_GENERAL, "listeners", 1)
	placed := false
	never := &evsTestRefusal{
		status: http.StatusNotFound, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND},
	}
	answer := never
	test.sourceClient = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !placed && strings.Contains(request.URL.Path, evsUrlId(unplaced.RepoId)) {
			evsTestRefuse(writer, answer)
			return
		}
		test.source.ServeHTTP(writer, request)
	}), newEvsTestStore(t)).client
	engine := test.engine()
	test.propose(engine)
	unplaced.Admin, unplaced.Step = true, SidecarMigrationStepNone
	holder := testConfigId("nas")
	run := &storageMigrationRun{engine: engine, source: test.sourceClient, destination: test.destinationClient, migration: &SidecarMigration{
		MigrationId: test.migrationId, Whole: true, LogHandedOver: true, State: SidecarMigrationRunning,
		Destination: &StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder}, Repos: []*SidecarMigrationRepo{unplaced},
	}}
	if err := run.inventory(t.Context()); err != nil || unplaced.Step != SidecarMigrationStepInventoried || unplaced.ObjectCount != 0 {
		t.Fatalf("counting a repo its store never held: %+v, %v", unplaced, err)
	}
	next, err := run.wholeStep(t.Context(), unplaced)
	if err != nil || next != SidecarMigrationStepFreed || !unplaced.Unplaced {
		t.Fatalf("moving a repo its store never held: %s, %+v, %v", next, unplaced, err)
	}
	unplaced.Step = next
	if err := run.checkUnplaced(t.Context()); err != nil || !unplaced.Finished() {
		t.Fatalf("asked again, the store still holds nothing: %+v, %v", unplaced, err)
	}
	// an answer that says nothing of the repo lets no client switch: its device may have pushed there meanwhile
	for _, silent := range []*evsTestRefusal{
		{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}},
		{status: http.StatusForbidden, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}},
	} {
		answer = silent
		if err := run.checkUnplaced(t.Context()); !errors.Is(err, errStorageMigrateRetryPending) || !unplaced.Unplaced || !unplaced.Finished() {
			t.Fatalf("a store that answers %d was read as holding nothing: %+v, %v", silent.status, unplaced, err)
		}
	}
	answer = &evsTestRefusal{
		status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED},
	}
	if err := run.checkUnplaced(t.Context()); err != nil || !unplaced.Finished() {
		t.Fatalf("a repo deleted there since holds up the switch: %+v, %v", unplaced, err)
	}
	placed = true
	if err := run.checkUnplaced(t.Context()); !errors.Is(err, errStorageMigrateRetryPending) || unplaced.Finished() || unplaced.Unplaced || unplaced.ObjectCount == 0 {
		t.Fatalf("its device reached the old store meanwhile: %+v, %v", unplaced, err)
	}
	lost := &EvsError{Status: http.StatusNotFound, Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}
	if !run.unplacedAtSource(unplaced.RepoId, lost) {
		t.Fatal("a repo this device never read counts as one its store lost")
	}
	if err := test.sourceClient.Pins().Raise(&EvsPin{RepoId: unplaced.RepoId, RefId: testConfigId("main"), Version: 3, Chain: sha256.Sum256([]byte("chain"))}); err != nil {
		t.Fatal(err)
	}
	if run.unplacedAtSource(unplaced.RepoId, lost) {
		t.Fatal("a repo this device has read counts as one its store never held")
	}
}

// A whole move whose last repo is finished asks the old store again right before the switch, however often it stopped on
// the way: a repo whose device reached that store during a pause moves, and one whose activation got no answer is asked
// for by the next run. A source that is over is asked nothing: the clients switched before the run was cut off.
func TestStorageMigrateWholeAsksTheOldStoreAgainAfterEveryStop(t *testing.T) {
	test := newStorageClashTest(t)
	unplaced := test.sourceRepo("listeners", protocol.RepoKind_REPO_KIND_GENERAL, "listeners", 1)
	const absent, unanswered, placed = 0, 1, 2
	state, activations := absent, 0
	test.sourceClient = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case state == placed || !strings.Contains(request.URL.Path, evsUrlId(unplaced.RepoId)):
			test.source.ServeHTTP(writer, request)
		case state == absent:
			evsTestRefuse(writer, &evsTestRefusal{
				status: http.StatusNotFound, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND},
			})
		case strings.HasSuffix(request.URL.Path, "/activate"):
			activations += 1
			evsTestRefuse(writer, &evsTestRefusal{
				status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE},
			})
		default:
			evsTestRefuse(writer, &evsTestRefusal{
				status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING},
			})
		}
	}), newEvsTestStore(t)).client
	unplaced.Admin, unplaced.Unplaced, unplaced.Step = true, true, SidecarMigrationStepFreed
	holder, genesis := testConfigId("nas"), evsTestBytes("network Genesis", 32)
	migration := &SidecarMigration{
		MigrationId: test.migrationId, Whole: true, LogHandedOver: true, Detected: true, State: SidecarMigrationRunning, Reason: SidecarMigrationUpgrade,
		Source:      StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder, GenesisSha256: genesis},
		Destination: &StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: genesis},
		Repos:       []*SidecarMigrationRepo{unplaced},
	}
	engine := test.engine()
	switched, paused, over, left := 0, false, false, []Id{}
	var gone error
	engine.args.Barrier = func(at StorageMigrateBarrier, migrationId Id, repoId Id) error {
		if at == StorageMigrateBarrierSwitch && paused {
			return errStorageMigratePaused
		}
		return nil
	}
	engine.args.WholeAccess = func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationWholeAccess, error) {
		access := &StorageMigrationWholeAccess{SourceOver: over, Switch: func(ctx context.Context) error {
			switched += 1
			return nil
		}, Leaves: func(ctx context.Context, unplaced []Id) error {
			left = append(left, unplaced...)
			return nil
		}}
		if !sourceNeeded {
			return access, nil
		}
		if gone != nil {
			return nil, gone
		}
		access.Source, access.Destination = test.sourceClient, test.destinationClient
		access.Repos = func(ctx context.Context) ([]*SidecarMigrationRepo, error) {
			return nil, errors.New("the log left already")
		}
		access.HandOver = func(ctx context.Context, migrationId Id, check func([]*SidecarMigrationRepo) error) error {
			return errors.New("the log left already")
		}
		access.Arrive = func(ctx context.Context, migrationId Id, arrivalId Id, repoId Id) error {
			return errors.New("no repo arrives here")
		}
		return access, nil
	}
	drive := func() error {
		t.Helper()
		migration.State = SidecarMigrationRunning
		run, err := engine.newWholeRun(t.Context(), migration)
		if err != nil {
			return err
		}
		return run.drive(t.Context())
	}
	paused = true
	if err := drive(); err != nil || migration.State != SidecarMigrationPaused || switched != 0 {
		t.Fatalf("paused before the switch: %+v, %v", migration, err)
	}
	paused, state = false, unanswered
	for asked := 1; asked <= 2; asked++ {
		before := activations
		if err := drive(); !errors.Is(err, errStorageMigrateRetryPending) || migration.State != SidecarMigrationPaused || activations == before || switched != 0 {
			t.Fatalf("run %d with no answer to the activation: %+v, %v", asked, migration, err)
		}
	}
	state = placed
	if err := drive(); !errors.Is(err, errStorageMigrateRetryPending) || unplaced.Unplaced || unplaced.Step != SidecarMigrationStepInventoried ||
		unplaced.ObjectCount == 0 || switched != 0 {
		t.Fatalf("its device reached the old store during the pause: %+v, %v", unplaced, err)
	}
	unplaced.Unplaced, unplaced.Step = true, SidecarMigrationStepFreed
	run := &storageMigrationRun{engine: engine, migration: migration, whole: &StorageMigrationWholeAccess{}}
	if err := run.checkUnplaced(t.Context()); !errors.Is(err, errStorageWholeUnasked) || !errors.Is(err, errStorageMigrateRetryPending) {
		t.Fatalf("a run without its source goes on to the switch: %v", err)
	}
	// api's word that it holds no log of the network's ends a hosted source alone
	gone = errors.Join(errStorageMigrateRetryPending, &SidecarApiError{Status: http.StatusConflict, Code: storageLogLocalCode})
	if err := drive(); !errors.Is(err, errStorageMigrateRetryPending) || switched != 0 {
		t.Fatalf("a held store that did not open was passed over: %v", err)
	}
	migration.Source, *migration.Destination = *migration.Destination, migration.Source
	if err := drive(); err != nil || migration.State != SidecarMigrationDone || switched != 1 {
		t.Fatalf("the hosted store is gone, its grace over: %+v, %v", migration, err)
	}
	gone, over = errors.New("the store closed as the clients left it"), true
	if err := drive(); err != nil || migration.State != SidecarMigrationDone || switched != 2 {
		t.Fatalf("cut off after the switch: %+v, %v", migration, err)
	}
	if !slices.Equal(left, []Id{unplaced.RepoId, unplaced.RepoId}) {
		t.Fatalf("the two ends of the move told %v as never held by the old store, not the listeners each time", left)
	}
}

// A repo that waits for its first key holds nothing either: a whole move goes on without it and asks once more before
// the stores switch. One whose keys are there, whose device stopped before it said so, is activated and moves as any.
func TestStorageMigrateWholeGoesOnPastARepoWithNoKeyYet(t *testing.T) {
	test := newStorageClashTest(t)
	unkeyed := test.sourceRepo("drafts", protocol.RepoKind_REPO_KIND_GENERAL, "drafts", 1)
	const waiting, keyed, active = 0, 1, 2
	state, activations := waiting, 0
	test.sourceClient = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if state == active || !strings.Contains(request.URL.Path, evsUrlId(unkeyed.RepoId)) {
			test.source.ServeHTTP(writer, request)
			return
		}
		code := protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/activate") {
			activations += 1
			if state == keyed {
				state = active
				writer.WriteHeader(http.StatusOK)
				return
			}
			code = protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY
		}
		evsTestRefuse(writer, &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: code}})
	}), newEvsTestStore(t)).client
	engine := test.engine()
	test.propose(engine)
	unkeyed.Admin, unkeyed.Step = true, SidecarMigrationStepNone
	holder := testConfigId("nas")
	run := &storageMigrationRun{engine: engine, source: test.sourceClient, destination: test.destinationClient, migration: &SidecarMigration{
		MigrationId: test.migrationId, Whole: true, LogHandedOver: true, State: SidecarMigrationRunning,
		Destination: &StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder}, Repos: []*SidecarMigrationRepo{unkeyed},
	}}
	if err := run.inventory(t.Context()); err != nil || unkeyed.Step != SidecarMigrationStepInventoried || unkeyed.ObjectCount != 0 {
		t.Fatalf("counting a repo with no key: %+v, %v", unkeyed, err)
	}
	next, err := run.wholeStep(t.Context(), unkeyed)
	if err != nil || next != SidecarMigrationStepFreed || !unkeyed.Unplaced {
		t.Fatalf("moving a repo with no key: %s, %+v, %v", next, unkeyed, err)
	}
	unkeyed.Step = next
	if err := run.checkUnplaced(t.Context()); err != nil || !unkeyed.Finished() || activations != 3 {
		t.Fatalf("asked again, it still has no key: %+v, %v, after %d activations", unkeyed, err, activations)
	}
	state = keyed
	if err := run.checkUnplaced(t.Context()); !errors.Is(err, errStorageMigrateRetryPending) || unkeyed.Finished() || unkeyed.Unplaced || unkeyed.ObjectCount == 0 {
		t.Fatalf("its key came meanwhile: %+v, %v", unkeyed, err)
	}
	state, unkeyed.Step, unkeyed.ObjectCount = keyed, SidecarMigrationStepNone, 0
	if err := run.inventory(t.Context()); err != nil || unkeyed.Step != SidecarMigrationStepInventoried || unkeyed.ObjectCount == 0 {
		t.Fatalf("counting a repo whose keys are there: %+v, %v", unkeyed, err)
	}
}

func TestStorageMigrateClashDestinationSelectionKeepsTrustedRefs(t *testing.T) {
	test := newStorageClashTest(t)
	engine := test.engine()
	holder := test.pixel
	first := evsTestBytes("island Genesis", 32)
	second := evsTestBytes("other island Genesis", 32)
	proposal := &StorageMigrationProposal{
		MigrationId: test.migrationId, Reason: SidecarMigrationUpgrade,
		Source: StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: evsTestBytes("source Genesis", 32)},
		Destinations: []StorageStoreRef{
			{Mode: StorageModeIsland, HolderId: &holder, GenesisSha256: bytes.Clone(first)},
			{Mode: StorageModeIsland, HolderId: &holder, GenesisSha256: bytes.Clone(second)},
		},
		Repos: []*SidecarMigrationRepo{},
	}
	opened := false
	engine.args.Client = func(context.Context, StorageStoreRef) (*EvsClient, error) {
		opened = true
		return nil, errors.New("unexpected store open")
	}
	migration, err := engine.Propose(t.Context(), proposal)
	if err != nil {
		t.Fatal(err)
	}
	proposal.Destinations[0].GenesisSha256[0] ^= 1
	migration.Source.GenesisSha256[0] ^= 1
	*migration.Destinations[1].HolderId = evsTestId("a changed holder")
	if _, err := engine.Start(t.Context(), test.migrationId, holder, SidecarActConfirmed); !errors.Is(err, errInvalidSettings) || opened {
		t.Fatalf("ambiguous destination: opened %t, %v", opened, err)
	}
	current, err := engine.Get(test.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	if current.State != SidecarMigrationPending || current.Destination != nil ||
		!current.Source.Equal(proposal.Source) || !bytes.Equal(current.Destinations[0].GenesisSha256, first) ||
		!bytes.Equal(current.Destinations[1].GenesisSha256, second) || *current.Destinations[1].HolderId != holder {
		t.Fatalf("the candidate references changed: %+v", current)
	}
}

// One holder's stores of two Geneses are two, whichever of them is the network's: what an export brought back to the
// device that holds the network's store moves into that store. Under one Genesis, or one that is not known, they may be one
// service, and nothing is cut there.
func TestStorageMigrateTakesTwoStoresOfOneHolder(t *testing.T) {
	holder := evsTestId("the holder of both")
	first, second := evsTestBytes("the first Genesis", 32), evsTestBytes("the second Genesis", 32)
	for _, modes := range [][2]StorageMode{
		{StorageModeIsland, StorageModeIsland}, {StorageModeIsland, StorageModeNetwork}, {StorageModeNetwork, StorageModeIsland},
	} {
		for _, c := range []struct {
			source, destination []byte
			two                 bool
		}{
			{source: first, destination: second, two: true},
			{source: first, destination: first},
			{source: first},
			{destination: second},
		} {
			err := storageMigrateCheckHolders(StorageStoreRef{Mode: modes[0], HolderId: &holder, GenesisSha256: c.source},
				StorageStoreRef{Mode: modes[1], HolderId: &holder, GenesisSha256: c.destination})
			if c.two && err != nil || !c.two && !errors.Is(err, ErrStorageMigrationIncomplete) {
				t.Errorf("%s into %s, two stores %t: %v", modes[0], modes[1], c.two, err)
			}
		}
	}
}

// A mode change on one holder is a refresh. Even a previously saved prefix cannot run a cut on the shared service.
func TestStorageMigrateClashRejectsSameHolderAcrossModes(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeNetwork} {
		func(t *testing.T) {
			test := newStorageClashTest(t)
			repo := test.sourceRepo("listeners", protocol.RepoKind_REPO_KIND_LISTENERS, "", 10)
			engine := test.engine()
			engine.args.Client = func(context.Context, StorageStoreRef) (*EvsClient, error) {
				t.Fatal("a same-holder migration opened a store client")
				return nil, nil
			}
			source := StorageStoreRef{Mode: mode, HolderId: &test.pixel, GenesisSha256: evsTestBytes("shared Genesis", 32)}
			destination := source.clone()
			destination.Mode = StorageModeNetwork
			if mode == StorageModeNetwork {
				destination.Mode = StorageModeIsland
			}
			if storageMigrationScopeDigest(source) == storageMigrationScopeDigest(destination) || !storageRefreshMoves(source, destination, false) {
				t.Fatal("the fixture needs distinct client scopes and an in-place mode change")
			}
			other := evsTestId("another holder")
			distinct := destination.clone()
			distinct.HolderId = &other
			if err := storageMigrateCheckHolders(source, distinct); err != nil {
				t.Fatalf("different holders: %v", err)
			}
			_, err := engine.Propose(t.Context(), &StorageMigrationProposal{
				MigrationId: test.migrationId, Reason: SidecarMigrationStoreMoved, Source: source,
				Destinations: []StorageStoreRef{destination}, Repos: test.repos,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := engine.Start(t.Context(), test.migrationId, test.pixel, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationIncomplete) {
				t.Fatalf("same-holder start: %v", err)
			}
			saved, err := engine.Get(test.migrationId)
			if err != nil || saved.State != SidecarMigrationPending || saved.Destination != nil {
				t.Fatalf("the pending proposal changed: %+v, %v", saved, err)
			}
			saved.State, saved.Destination, saved.Detected = SidecarMigrationRunning, &destination, true
			saved.Repos[0].SameId, saved.Repos[0].Step = StorageMigrateSameIdPrefix, SidecarMigrationStepForked
			if err := engine.save(saved); err != nil {
				t.Fatal(err)
			}
			if _, err := engine.Resume(t.Context(), test.migrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationIncomplete) {
				t.Fatalf("same-holder prefix resume: %v", err)
			}
			if len(test.source.callsOf(repo.RepoId)) != 0 || len(test.destination.callsOf(repo.RepoId)) != 0 {
				t.Fatal("a same-holder migration touched the service")
			}
		}(t)
	}
}

func TestStorageMigrateClashCrossLogRequiresVerifiedRelease(t *testing.T) {
	test := newStorageClashTest(t)
	general := protocol.RepoKind_REPO_KIND_GENERAL
	same := test.sourceRepo("same", general, "same", 10)
	named := test.sourceRepo("notes", general, "notes", 10)
	listeners := test.sourceRepo("listeners", protocol.RepoKind_REPO_KIND_LISTENERS, "", 10)
	test.heldRepo("same", general, "same").RepoId = same.RepoId
	test.heldRepo("notes", general, "notes")
	test.heldRepo("listeners", listeners.Kind, "").RepoId = listeners.RepoId
	storageClashTestInboxRows(test)
	test.merges = StorageMerges()
	test.merges.Register(listeners.Kind, func(context.Context, *StorageMergeArgs) (*StorageMergeResult, error) {
		t.Fatal("a listeners handler ran for a protected arrival")
		return nil, nil
	})
	migration := &SidecarMigration{MigrationId: test.migrationId, Repos: test.repos,
		Destination: &StorageStoreRef{Mode: StorageModeHosted}}
	run := &storageMigrationRun{engine: test.engine(), migration: migration,
		source: test.sourceClient, destination: test.destinationClient, mergeAccess: &StorageMigrationMergeAccess{}}
	if err := run.detect(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, repo := range test.repos {
		clash := storageClashTestClashOf(t, migration, repo)
		if !slices.Equal(clash.Choices, []SidecarMigrationResolution{SidecarMigrationSkip}) {
			t.Fatalf("cross-log choices for %s: %v", repo.Name, clash.Choices)
		}
	}
	for _, route := range []storageMigrateRoute{storageMigrateRouteMerge, storageMigrateRoutePrefix, storageMigrateRouteExtends} {
		if step, err := run.repoStep(t.Context(), same, route); step != same.Step || !errors.Is(err, ErrStorageMigrationIncomplete) {
			t.Fatalf("recorded logical route %d: %s, %v", route, step, err)
		}
	}
	// A restart with a protected cut still needs a verified release, even without the original access provider.
	run.mergeAccess = nil
	cut := evsTestId("protected listener cut")
	listeners.SourceCutId = &cut
	for _, saved := range []SidecarMigrationStep{SidecarMigrationStepCut, SidecarMigrationStepForked, SidecarMigrationStepMerged} {
		listeners.Step = saved
		step, err := run.repoStep(t.Context(), listeners, storageMigrateRouteExtends)
		if step != saved || !errors.Is(err, ErrStorageMigrationIncomplete) || listeners.SourceCutId == nil || *listeners.SourceCutId != cut {
			t.Fatalf("protected listeners at %s: %s, %v", saved, step, err)
		}
	}
	if len(test.source.callsOf(same.RepoId)) != 0 || len(test.source.callsOf(named.RepoId)) != 0 || len(test.source.callsOf(listeners.RepoId)) != 0 {
		t.Fatal("unavailable cross-log routes changed the source")
	}
}

// Another device makes the network's mailcfg after the detection found none: the log refuses the mover's, which is then
// asked as the meeting that it is, and any other refusal stays one to retry or skip.
func TestStorageMigrateClashOfASingletonMadeMeanwhile(t *testing.T) {
	test := newStorageClashTest(t)
	mailcfg := test.sourceRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "", 10)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "", 10)
	made := test.heldRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "")
	storageClashTestInboxRows(test)
	for _, repo := range slices.Concat(test.repos, test.held) {
		repo.Kind = protocol.RepoKind_REPO_KIND_UNSPECIFIED
	}
	test.merges = NewStorageMergeRegistry()
	test.merges.Register(protocol.RepoKind_REPO_KIND_MAILCFG, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		return &StorageMergeResult{Written: 1}, nil
	})
	held := []*SidecarMigrationRepo{}
	migration := &SidecarMigration{MigrationId: test.migrationId, Repos: test.repos, Source: StorageStoreRef{Mode: StorageModeIsland},
		Destination: &StorageStoreRef{Mode: StorageModeNetwork}}
	run := &storageMigrationRun{engine: test.engine(), migration: migration, source: test.sourceClient, destination: test.destinationClient,
		keys: &StorageMigrateKeys{},
		mergeAccess: &StorageMigrationMergeAccess{
			Repos:      func(ctx context.Context) ([]*SidecarMigrationRepo, error) { return held, nil },
			Readmit:    func(ctx context.Context) ([]*StorageMigrateReadmit, error) { return nil, nil },
			CreateRepo: func(ctx context.Context, migrationId Id, repoId Id) error { return ErrConfigRefused },
		}}
	if err := run.detect(t.Context()); err != nil || len(migration.Clashes) != 0 {
		t.Fatalf("the detection: %+v, %v", migration.Clashes, err)
	}
	var raised *storageMigrateClashError
	if err := run.place(t.Context(), mailcfg); !errors.As(err, &raised) || raised.reason != SidecarMigrationClashRefused {
		t.Fatalf("a refusal with no other mailcfg in the log: %v", err)
	}

	held = test.held
	if err := run.place(t.Context(), notes); !errors.As(err, &raised) || len(migration.Clashes) != 0 {
		t.Fatalf("a refused repo the network may hold many of: %+v, %v", migration.Clashes, err)
	}
	var asked *storageMigrateReopenError
	if err := run.place(t.Context(), mailcfg); !errors.As(err, &asked) {
		t.Fatalf("a refusal with another mailcfg in the log: %v", err)
	}
	clash := storageClashTestClashOf(t, migration, mailcfg)
	if clash.Reason != SidecarMigrationClashSingleton || *clash.WithRepoId != made.RepoId || clash.Order != 1 || !clash.Open() ||
		!slices.Equal(clash.Choices, []SidecarMigrationResolution{SidecarMigrationMerge, SidecarMigrationSkip}) || !migration.openClash() {
		t.Fatalf("the clash: %+v", clash)
	}
}

// Two logs name a member's mailbox, its addresses and its vault each their own: each pair meets as one clash, whose
// kinds are read from the logs' own rows. The mail and the addresses may merge, the vault where the migration's stores
// bind its merge and only there, and nothing of the source goes before the destination's log and repo answer with what
// the merge wrote.
func TestStorageMigrateClashMergesBetweenTwoLogs(t *testing.T) {
	test := newStorageClashTest(t)
	mailbox := test.sourceRepo("mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, "", 10)
	mailcfg := test.sourceRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "", 10)
	vault := test.sourceRepo("vault", protocol.RepoKind_REPO_KIND_VAULT, "", 10)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "", 10)
	heldMailbox := test.heldRepo("mailbox", protocol.RepoKind_REPO_KIND_MAILBOX, "")
	test.heldRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "")
	test.heldRepo("vault", protocol.RepoKind_REPO_KIND_VAULT, "")
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "")
	storageClashTestInboxRows(test)
	member, other := evsTestId("sam"), evsTestId("another member")
	rowOf := func(client *EvsClient, repoId Id) *protocol.AclRepo {
		return client.args.Config().(*storageClashTestRepoRows).rows[repoId]
	}
	for _, repo := range []*SidecarMigrationRepo{mailbox, vault} {
		rowOf(test.sourceClient, repo.RepoId).OwnerMemberId = member.Bytes()
	}
	for _, repo := range test.held[:3] {
		if repo.Kind != protocol.RepoKind_REPO_KIND_MAILCFG {
			rowOf(test.destinationClient, repo.RepoId).OwnerMemberId = member.Bytes()
		}
	}
	// what the inventory of a merge knows: each repo's id alone
	for _, repo := range slices.Concat(test.repos, test.held) {
		repo.Kind = protocol.RepoKind_REPO_KIND_UNSPECIFIED
	}
	test.destination.evs = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := proto.Marshal(&protocol.EvsRefsReply{Format: 1, All: true})
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})
	merges := []Id{}
	keysMissing := true
	test.merges = NewStorageMergeRegistry()
	for _, kind := range []protocol.RepoKind{
		protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_MAILCFG, protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_GENERAL,
	} {
		test.merges.Register(kind, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
			if keysMissing {
				return nil, fmt.Errorf("the destination's mailbox: %w", ErrGkmKeyMissing)
			}
			merges = append(merges, args.Destination.RepoId())
			return &StorageMergeResult{Written: 1}, nil
		})
	}
	keysOf := []Id{}
	migration := &SidecarMigration{MigrationId: test.migrationId, Repos: test.repos, Source: StorageStoreRef{Mode: StorageModeIsland},
		Destination: &StorageStoreRef{Mode: StorageModeNetwork}}
	run := &storageMigrationRun{engine: test.engine(), migration: migration, source: test.sourceClient, destination: test.destinationClient,
		mergeAccess: &StorageMigrationMergeAccess{
			Repos:   func(ctx context.Context) ([]*SidecarMigrationRepo, error) { return test.held, nil },
			Readmit: func(ctx context.Context) ([]*StorageMigrateReadmit, error) { return nil, nil },
			TargetKeys: func(ctx context.Context, repoId Id) error {
				keysOf = append(keysOf, repoId)
				return nil
			},
		}}
	if err := run.detect(t.Context()); err != nil {
		t.Fatal(err)
	}
	merge, skip := SidecarMigrationMerge, SidecarMigrationSkip
	for repo, choices := range map[*SidecarMigrationRepo][]SidecarMigrationResolution{mailbox: {merge, skip}, mailcfg: {merge, skip}, vault: {skip}} {
		clash := storageClashTestClashOf(t, migration, repo)
		if clash.Reason != SidecarMigrationClashSingleton || !slices.Equal(clash.Choices, choices) {
			t.Fatalf("%s meets the destination's as %s, choices %v", repo.Kind, clash.Reason, clash.Choices)
		}
	}
	if migration.clashOfRepo(notes.RepoId) != nil || len(migration.Clashes) != 3 {
		t.Fatalf("the clashes: %+v", migration.Clashes)
	}
	// another member's vault is no clash with this one's
	rowOf(test.destinationClient, test.held[2].RepoId).OwnerMemberId = other.Bytes()
	apart := &storageMigrationRun{engine: run.engine, migration: &SidecarMigration{MigrationId: test.migrationId, Source: migration.Source,
		Destination: migration.Destination, Repos: []*SidecarMigrationRepo{{RepoId: vault.RepoId}}},
		source: run.source, destination: run.destination, mergeAccess: run.mergeAccess}
	if err := apart.detect(t.Context()); err != nil || len(apart.migration.Clashes) != 0 {
		t.Fatalf("two members' vaults: %+v, %v", apart.migration.Clashes, err)
	}

	migration.clashOfRepo(mailbox.RepoId).Choice = merge
	step := func(want SidecarMigrationStep) error {
		t.Helper()
		next, err := run.repoStep(t.Context(), mailbox, run.routeOf(mailbox))
		if next != want {
			t.Fatalf("the mailbox went to %s, not %s: %v", next, want, err)
		}
		if err == nil {
			mailbox.Step = next
		}
		return err
	}
	if err := step(SidecarMigrationStepCut); err != nil || mailbox.SourceCutId == nil {
		t.Fatalf("the source's cut: %v", err)
	}
	if err := step(SidecarMigrationStepMerged); !errors.Is(err, errStorageMigrateSourcePending) {
		t.Fatalf("a merge before this device's key of the destination's mailbox: %v", err)
	}
	keysMissing = false
	if err := step(SidecarMigrationStepMerged); err != nil || !slices.Equal(merges, []Id{heldMailbox.RepoId}) || !slices.Contains(keysOf, heldMailbox.RepoId) {
		t.Fatalf("the merge: into %v with the keys of %v, %v", merges, keysOf, err)
	}
	row := rowOf(test.destinationClient, heldMailbox.RepoId)
	row.Deletion = &protocol.AclRepoDeletionRow{DeletedAt: 1}
	if err := step(SidecarMigrationStepFreed); !errors.Is(err, errStorageMigrateSourcePending) || !errors.Is(err, ErrStorageMigrateMismatch) {
		t.Fatalf("the source's release after the destination's mailbox was deleted: %v", err)
	}
	row.Deletion = nil
	test.destination.missing[evsUrlId(heldMailbox.RepoId)] = true
	if err := step(SidecarMigrationStepFreed); !errors.Is(err, errStorageMigrateSourcePending) {
		t.Fatalf("the source's release with no answer of the destination's: %v", err)
	}
	if state := test.source.states[evsUrlId(mailbox.RepoId)]; state != protocol.EvsRepoState_EVS_REPO_MOVING {
		t.Fatalf("the source is %s before its release", state)
	}
	delete(test.destination.missing, evsUrlId(heldMailbox.RepoId))
	if err := step(SidecarMigrationStepFreed); err != nil || test.source.states[evsUrlId(mailbox.RepoId)] != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("the source's release: %v", err)
	}
	// a vault's merge these stores bind none of, one registered for a single log aside: nothing is cut
	migration.clashOfRepo(vault.RepoId).Choice = merge
	if _, err := run.repoStep(t.Context(), vault, run.routeOf(vault)); !errors.Is(err, ErrStorageMigrationIncomplete) || len(test.source.callsOf(vault.RepoId)) != 0 {
		t.Fatalf("a vault's merge into another log: %v", err)
	}
	rowOf(test.destinationClient, test.held[2].RepoId).OwnerMemberId = member.Bytes()
	vaultInto := []Id{}
	run.mergeAccess.MergeVault = func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		vaultInto = append(vaultInto, args.Destination.RepoId())
		return &StorageMergeResult{Written: 1}, nil
	}
	moved := &SidecarMigrationRepo{RepoId: vault.RepoId}
	bound := &storageMigrationRun{engine: run.engine, migration: &SidecarMigration{MigrationId: test.migrationId, Source: migration.Source,
		Destination: migration.Destination, Repos: []*SidecarMigrationRepo{moved}},
		source: run.source, destination: run.destination, mergeAccess: run.mergeAccess}
	if err := bound.detect(t.Context()); err != nil {
		t.Fatal(err)
	}
	clash := storageClashTestClashOf(t, bound.migration, moved)
	if !slices.Equal(clash.Choices, []SidecarMigrationResolution{merge, skip}) {
		t.Fatalf("a bound vault merge offers %v", clash.Choices)
	}
	clash.Choice = merge
	for _, want := range []SidecarMigrationStep{SidecarMigrationStepCut, SidecarMigrationStepMerged, SidecarMigrationStepFreed} {
		next, err := bound.repoStep(t.Context(), moved, bound.routeOf(moved))
		if err != nil || next != want {
			t.Fatalf("the vault went to %s, not %s: %v", next, want, err)
		}
		moved.Step = next
	}
	if !slices.Equal(vaultInto, []Id{test.held[2].RepoId}) || test.source.states[evsUrlId(vault.RepoId)] != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("the vault merged into %v, its source %s", vaultInto, test.source.states[evsUrlId(vault.RepoId)])
	}
}

// Two logs' configs each name a repo "notes": the two meet as a clash by kind and name, a third of that name in another
// kind meets nothing, and every repo that moves takes its name along in one signing, the kept one its device's.
func TestStorageMigrateClashByNameBetweenTwoLogs(t *testing.T) {
	test := newStorageClashTest(t)
	general, record := protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD
	notes := test.sourceRepo("notes", general, "", 10)
	photos := test.sourceRepo("photos", general, "", 10)
	ledger := test.sourceRepo("ledger", record, "", 10)
	unnamed := test.sourceRepo("unnamed", general, "", 10)
	code := test.sourceRepo("code", general, "", 10)
	held := test.heldRepo("notes", general, "notes")
	test.heldRepo("ledger", general, "ledger")
	test.heldRepo("unnamed", general, "")
	test.heldRepo("code", general, "code")
	storageClashTestInboxRows(test)
	for _, repo := range slices.Concat(test.repos, test.held) {
		repo.Kind = protocol.RepoKind_REPO_KIND_UNSPECIFIED
	}
	sourceNames := map[Id]string{notes.RepoId: "notes", photos.RepoId: "photos", ledger.RepoId: "ledger", code.RepoId: "code"}
	test.source.evs = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		reply := &protocol.EvsRefsReply{Format: 1, All: true}
		if strings.Contains(request.URL.Path, evsUrlId(code.RepoId)) {
			refId := evsTestId("code main")
			reply.Refs = append(reply.Refs, &protocol.EvsHeadSummary{RefId: refId.Bytes(), Version: 1, RefMode: protocol.EvsRefMode_EVS_REF_GIT})
		}
		body, _ := proto.Marshal(reply)
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})
	merged := func(context.Context, *StorageMergeArgs) (*StorageMergeResult, error) {
		return &StorageMergeResult{}, nil
	}
	test.merges = NewStorageMergeRegistry()
	test.merges.Register(general, merged)
	signed := []map[Id]string{}
	var refusal error
	rename := func(ctx context.Context, names map[Id]string) error {
		if refusal != nil {
			return refusal
		}
		signed = append(signed, maps.Clone(names))
		return nil
	}
	runOf := func(rename func(context.Context, map[Id]string) error) *storageMigrationRun {
		repos := []*SidecarMigrationRepo{}
		for _, repo := range test.repos {
			repos = append(repos, &SidecarMigrationRepo{RepoId: repo.RepoId, Admin: true})
		}
		return &storageMigrationRun{engine: test.engine(), source: test.sourceClient, destination: test.destinationClient,
			migration: &SidecarMigration{MigrationId: test.migrationId, Repos: repos,
				Source: StorageStoreRef{Mode: StorageModeIsland}, Destination: &StorageStoreRef{Mode: StorageModeNetwork}},
			mergeAccess: &StorageMigrationMergeAccess{
				SourceLabel: "Pixel",
				Repos:       func(ctx context.Context) ([]*SidecarMigrationRepo, error) { return test.held, nil },
				SourceNames: func(ctx context.Context) (map[Id]string, error) { return sourceNames, nil },
				Rename:      rename,
			}}
	}
	run := runOf(rename)
	if err := errors.Join(run.readSourceNames(t.Context()), run.detect(t.Context())); err != nil {
		t.Fatal(err)
	}
	keepBoth, merge, skip := SidecarMigrationKeepBoth, SidecarMigrationMerge, SidecarMigrationSkip
	clash := storageClashTestClashOf(t, run.migration, notes)
	if clash.Reason != SidecarMigrationClashName || *clash.WithRepoId != held.RepoId || clash.KeepBothName != "notes (Pixel)" ||
		!slices.Equal(clash.Choices, []SidecarMigrationResolution{keepBoth, merge, skip}) {
		t.Fatalf("the two repos named notes: %+v", clash)
	}
	// a git ref merges through a device's own mounts alone, and the clash says that none runs here
	if clash := storageClashTestClashOf(t, run.migration, code); clash.Reason != SidecarMigrationClashGit || !slices.Equal(clash.Choices, []SidecarMigrationResolution{keepBoth, skip}) {
		t.Fatalf("a git repo's clash: %q with %v", clash.Reason, clash.Choices)
	}
	if len(run.migration.Clashes) != 2 {
		t.Fatalf("the clashes: %+v", run.migration.Clashes)
	}
	run.migration.clashOfRepo(notes.RepoId).Choice = keepBoth
	run.migration.clashOfRepo(code.RepoId).Choice = skip

	refusal = errors.New("the network takes one base a minute")
	if err := run.carryNames(t.Context()); !errors.Is(err, errStorageMigrateRetryPending) || run.migration.NamesCarried {
		t.Fatalf("a signing that did not land: %v, carried %t", err, run.migration.NamesCarried)
	}
	refusal = nil
	for range 2 {
		if err := run.carryNames(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	want := map[Id]string{notes.RepoId: "notes (Pixel)", photos.RepoId: "photos", ledger.RepoId: "ledger"}
	if len(signed) != 1 || !maps.Equal(signed[0], want) {
		t.Fatalf("the names signed: %v, not once %v", signed, want)
	}
	if kept := storageMigrateKeptName(strings.Repeat("é", 64), "Pixel"); len(kept) != 128 || !strings.HasSuffix(kept, "é (Pixel)") {
		t.Fatalf("a long name kept beside another: %d bytes, %q", len(kept), kept)
	}
	// keep both's own step names its repo through the same seam
	if err := run.rename(t.Context(), run.migration.repo(notes.RepoId)); err != nil || len(signed) != 2 || !maps.Equal(signed[1], map[Id]string{notes.RepoId: "notes (Pixel)"}) {
		t.Fatalf("the kept repo's rename: %v, %v", signed, err)
	}

	// into a store an export brought back, that store's repo is the one named for the export and the other keeps its name
	restored := runOf(rename)
	restored.migration.DestinationExportMillis = time.Date(2026, time.November, 20, 15, 4, 5, 0, time.UTC).UnixMilli()
	if err := errors.Join(restored.readSourceNames(t.Context()), restored.detect(t.Context())); err != nil {
		t.Fatal(err)
	}
	if clash := storageClashTestClashOf(t, restored.migration, notes); clash.KeepBothName != "notes (export 20 Nov)" || !clash.KeepBothHeld {
		t.Fatalf("beside an export's copy: %+v", clash)
	}
	restored.migration.clashOfRepo(notes.RepoId).Choice = keepBoth
	restored.migration.clashOfRepo(code.RepoId).Choice = skip
	signed = nil
	if err := errors.Join(restored.carryNames(t.Context()), restored.rename(t.Context(), restored.migration.repo(notes.RepoId))); err != nil {
		t.Fatal(err)
	}
	both := map[Id]string{notes.RepoId: "notes", held.RepoId: "notes (export 20 Nov)"}
	carried := map[Id]string{photos.RepoId: "photos", ledger.RepoId: "ledger"}
	maps.Copy(carried, both)
	if len(signed) != 2 || !maps.Equal(signed[0], carried) || !maps.Equal(signed[1], both) {
		t.Fatalf("the names signed beside an export's copy: %v", signed)
	}

	// a device that may not sign the destination's settings is offered no keep both, and moves its repos unnamed
	member := runOf(nil)
	if err := errors.Join(member.readSourceNames(t.Context()), member.detect(t.Context()), member.carryNames(t.Context())); err != nil {
		t.Fatal(err)
	}
	if clash := storageClashTestClashOf(t, member.migration, notes); !slices.Equal(clash.Choices, []SidecarMigrationResolution{merge, skip}) || clash.KeepBothName != "" {
		t.Fatalf("a member's choices: %+v", clash)
	}
	if unnamedRepo := run.migration.repo(unnamed.RepoId); unnamedRepo.Name != "" || run.migration.clashOfRepo(unnamed.RepoId) != nil {
		t.Fatalf("a repo without a name: %+v", unnamedRepo)
	}
}

func TestStorageMigrateClashDetectionKeepsStartedArrivals(t *testing.T) {
	repo := &SidecarMigrationRepo{Step: SidecarMigrationStepVerified, BoundaryFiled: true, ActivationDigest: evsTestBytes("arrival", 32)}
	cut := evsTestId("source cut")
	repo.SourceCutId = &cut
	run := &storageMigrationRun{migration: &SidecarMigration{Repos: []*SidecarMigrationRepo{repo}}}
	if err := run.detect(t.Context()); err != nil || repo.Step != SidecarMigrationStepVerified || !repo.BoundaryFiled ||
		*repo.SourceCutId != cut || len(run.migration.Clashes) != 0 {
		t.Fatalf("an older verified arrival was reconsidered: %+v, %v", repo, err)
	}
}

// A merge that cannot take its repo reopens the clash without merge, the source moved back to active, the other
// repos going on; a skip then ends it.
func TestStorageMigrateClashRefusedMergeReopensWithoutIt(t *testing.T) {
	test := newStorageClashTest(t)
	test.merges = NewStorageMergeRegistry()
	test.merges.Register(protocol.RepoKind_REPO_KIND_MAILCFG, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		return nil, errors.Join(ErrStorageMergeRefused, errors.New("a record another device created"))
	})
	test.merges.Register(protocol.RepoKind_REPO_KIND_GENERAL, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		return &StorageMergeResult{}, nil
	})
	mailcfg := test.sourceRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "", 10)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	test.heldRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "")
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	mailcfgClash := *storageClashTestClashOf(t, migration, mailcfg).ClashId
	if _, err := engine.ResolveClash(t.Context(), *storageClashTestClashOf(t, migration, notes).ClashId, string(SidecarMigrationMerge), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	reopened, err := engine.ResolveClash(t.Context(), mailcfgClash, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || reopened.State != SidecarMigrationClashed {
		t.Fatalf("the refused merge: %v, %v", reopened, err)
	}
	clash := storageClashTestClashOf(t, reopened, mailcfg)
	if !slices.Equal(clash.Choices, []SidecarMigrationResolution{SidecarMigrationSkip}) || clash.Choice != "" || !strings.Contains(clash.Error, "cannot take") {
		t.Fatalf("the reopened clash: %v, %q, %q", clash.Choices, clash.Choice, clash.Error)
	}
	if step := storageClashTestRepoOf(t, reopened, mailcfg).Step; step != SidecarMigrationStepInventoried {
		t.Fatalf("the refused repo's step %s", step)
	}
	if calls := test.source.callsOf(mailcfg.RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_ACTIVE"}) {
		t.Fatalf("the refused repo's source: %v", calls)
	}
	if step := storageClashTestRepoOf(t, reopened, notes).Step; step != SidecarMigrationStepFreed {
		t.Fatalf("the other repo stopped at %s", step)
	}
	if _, err := engine.ResolveClash(t.Context(), mailcfgClash, string(SidecarMigrationMerge), SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("merge again: %v", err)
	}
	done, err := engine.ResolveClash(t.Context(), mailcfgClash, string(SidecarMigrationSkip), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || storageClashTestRepoOf(t, done, mailcfg).Step != SidecarMigrationStepSkipped {
		t.Fatalf("the skip: %v, %v", done, err)
	}
}

// Restarting after the source was restored never reruns the refused merge.
func TestStorageMigrateClashRestartsAfterRestoringTheSource(t *testing.T) {
	test := newStorageClashTest(t)
	test.merges = NewStorageMergeRegistry()
	attempts := 0
	test.merges.Register(protocol.RepoKind_REPO_KIND_GENERAL, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		attempts++
		return nil, ErrStorageMergeRefused
	})
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	engine := test.engine()
	test.propose(engine)
	clash := storageClashTestClashOf(t, test.startClashed(engine), notes)
	test.kill = StorageMigrateBarrierReopen
	if _, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
		t.Fatalf("restoring the source: got %v, want a kill at the reopen barrier", err)
	}

	restarted := test.engine()
	recorded, err := restarted.Get(test.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	if step := storageClashTestRepoOf(t, recorded, notes).Step; step != SidecarMigrationStepReopening {
		t.Fatalf("repo step after the kill: %s", step)
	}
	if choice := storageClashTestClashOf(t, recorded, notes).Choice; choice != "" {
		t.Fatalf("clash answer after the kill: %s", choice)
	}
	resumed, err := restarted.Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if !errors.Is(err, ErrStorageClashOpen) || resumed.State != SidecarMigrationClashed {
		t.Fatalf("resuming the reopened clash: %v, %v", resumed, err)
	}
	if attempts != 1 {
		t.Fatalf("the refused merge ran %d times", attempts)
	}
	if calls := test.source.callsOf(notes.RepoId); !slices.Equal(calls, []string{
		"move EVS_REPO_MOVING", "move EVS_REPO_ACTIVE", "move EVS_REPO_ACTIVE",
	}) {
		t.Fatalf("the source: %v", calls)
	}
	done, err := restarted.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationSkip), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || done.Repos[0].Step != SidecarMigrationStepSkipped {
		t.Fatalf("the skip: %v, %v", done, err)
	}
}

// Keep both names the source's repo "<name> (<source>)" before its place, an import's source by its export's date;
// an engine whose rename is gone by the effect reopens the clash without keep both.
func TestStorageMigrateClashKeepBothRenamesBeforeItsPlace(t *testing.T) {
	test := newStorageClashTest(t)
	test.rename = true
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	// the place's groups step stops the run as a kill there would
	test.groups = func(repoId Id) error { return StorageMigrateKill(StorageMigrateBarrierCopy) }
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	clash := storageClashTestClashOf(t, migration, notes)
	if clash.KeepBothName != "notes (Pixel)" {
		t.Fatalf("kept as %q", clash.KeepBothName)
	}
	if _, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationKeepBoth), SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
		t.Fatalf("the keep both stopped at its place: %v", err)
	}
	if calls := test.destination.callsOf(notes.RepoId); !slices.Equal(calls, []string{"rename notes (Pixel)", "place"}) {
		t.Fatalf("the destination saw %v", calls)
	}
	recorded, err := test.engine().Get(test.migrationId)
	if err != nil || storageClashTestRepoOf(t, recorded, notes).Step != SidecarMigrationStepRenamed {
		t.Fatalf("the record after the kill: %v", err)
	}

	// an engine with no rename by the effect reopens the clash without keep both, nothing placed
	gone := newStorageClashTest(t)
	gone.rename = true
	goneNotes := gone.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	gone.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	goneEngine := gone.engine()
	gone.propose(goneEngine)
	goneClash := *storageClashTestClashOf(t, gone.startClashed(goneEngine), goneNotes).ClashId
	gone.kill = StorageMigrateBarrierResolve
	if _, err := goneEngine.ResolveClash(t.Context(), goneClash, string(SidecarMigrationKeepBoth), SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
		t.Fatalf("the answer killed before its effect: %v", err)
	}
	gone.rename = false
	reopened, err := gone.engine().Resume(t.Context(), gone.migrationId, SidecarActConfirmed)
	if err != nil || reopened.State != SidecarMigrationClashed {
		t.Fatalf("the effect with no rename: %v, %v", reopened, err)
	}
	reopenedClash := storageClashTestClashOf(t, reopened, goneNotes)
	if !slices.Equal(reopenedClash.Choices, []SidecarMigrationResolution{SidecarMigrationMerge, SidecarMigrationSkip}) || reopenedClash.Choice != "" ||
		storageClashTestRepoOf(t, reopened, goneNotes).Step != SidecarMigrationStepInventoried {
		t.Fatalf("the reopened clash offers %v", reopenedClash.Choices)
	}
	if calls := gone.destination.callsOf(goneNotes.RepoId); len(calls) != 0 {
		t.Fatalf("the destination saw %v", calls)
	}

	// an import names its export: "notes (export 20 Nov)"
	imported := newStorageClashTest(t)
	imported.rename = true
	imported.reason = SidecarMigrationImport
	imported.exported = time.Date(2026, time.November, 20, 15, 4, 5, 0, time.UTC).UnixMilli()
	importedNotes := imported.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	imported.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	importEngine := imported.engine()
	imported.propose(importEngine)
	if name := storageClashTestClashOf(t, imported.startClashed(importEngine), importedNotes).KeepBothName; name != "notes (export 20 Nov)" {
		t.Fatalf("an import keeps both as %q", name)
	}
}

// The source's label each suffix carries, and keep both's name.
func TestStorageMigrateClashLabels(t *testing.T) {
	holder := evsTestId("holder")
	for _, row := range []struct {
		migration *SidecarMigration
		want      string
	}{
		{migration: &SidecarMigration{Reason: SidecarMigrationUpgrade, Source: StorageStoreRef{Mode: StorageModeIsland, HolderId: &holder, Name: " Pixel "}}, want: "Pixel"},
		{migration: &SidecarMigration{Reason: SidecarMigrationDowngrade, Source: StorageStoreRef{Mode: StorageModeHosted}}, want: "hosted"},
		{migration: &SidecarMigration{Reason: SidecarMigrationImport, SourceExportMillis: time.Date(2026, time.March, 2, 0, 0, 0, 0, time.UTC).UnixMilli()}, want: "export 2 Mar"},
		{migration: &SidecarMigration{Reason: SidecarMigrationImport}, want: ""},
	} {
		if got := storageMigrateSourceLabel(row.migration); got != row.want {
			t.Errorf("%s from %s: %q, wanted %q", row.migration.Reason, row.migration.Source.Mode, got, row.want)
		}
	}
	if got := StorageMigrateKeepBothName("notes", "Pixel"); got != "notes (Pixel)" {
		t.Fatalf("kept as %q", got)
	}
}

// A detection with no Repos function matches by id alone, and fails closed for a repo it could only match by kind or
// name.
func TestStorageMigrateClashWithNoReposFailsClosedOnKinds(t *testing.T) {
	test := newStorageClashTest(t)
	test.sourceRepo("config", protocol.RepoKind_REPO_KIND_CONFIG, "", 10)
	engine := test.engine()
	engine.args.Repos = nil
	test.propose(engine)
	if _, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("a kind with no Repos function: %v", err)
	}
}

// A copy of world's repo as it stands, its commits, paths and segments, on a stand-in evs of its own: both stores'
// chains agree through world's head, as a restored export's or a store moved back up within a grace do.
func storageClashTestCopyWorld(world *evsTestWorld) *evsTestWorld {
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	copied := &evsTestWorld{
		t: world.t, repoId: world.repoId, refId: world.refId, signer: world.signer, config: world.config, gkm: world.gkm,
		generation: world.generation, commits: slices.Clone(world.commits), paths: map[string]*evsTestPath{},
		segments: maps.Clone(world.segments), window: world.window, serveVersion: map[string]uint64{}, mode: world.mode,
		gitState: maps.Clone(world.gitState), slots: maps.Clone(world.slots),
	}
	for path, state := range world.paths {
		copied.paths[path] = &evsTestPath{
			versions: maps.Clone(state.versions), newest: state.newest, removal: state.removal,
			removals: maps.Clone(state.removals), rows: slices.Clone(state.rows), home: state.home,
		}
	}
	return copied
}

// A writer of world through a clash test store's routes, its stand-in's push server behind them.
func storageClashTestWriter(t *testing.T, world *evsTestWorld) (*evsTestWriter, *storageClashTestStore) {
	t.Helper()
	server := newEvsTestPushServer(t, world)
	store := newStorageClashTestStore(server)
	gkm := newEvsTestWriteGkm()
	test := newEvsTestClient(t, store, newEvsTestStore(t))
	test.client.args.Gkm = gkm
	test.client.args.Config = func() GkmAuthView { return world.config }
	test.client.args.Sign = world.signer.sign
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: world.signer.sidecarId, ClientId: evsTestId("world client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	return &evsTestWriter{world: world, server: server, gkm: gkm, test: test, repo: test.client.Repo(world.repoId)}, store
}

// The same-id world: one repo on two stores whose histories agree through a common head, written past it on either.
type storageSameIdTest struct {
	*storageClashTest
	source      *evsTestWriter
	destination *evsTestWriter
	// whether the repo is the listeners repo, whose versionless files only a format 2 network writes (§26.6)
	listeners bool
}

// Writes paths on the source, then copies its repo as the destination's.
func newStorageSameIdTest(t *testing.T, common map[string]string) *storageSameIdTest {
	t.Helper()
	return newStorageSameIdTestOf(t, common, false)
}

// A same-id test of a listeners repo: versionless from its creation (§26.6), so the kind, format 2 and a standing row
// for the world's writer, which a listeners repo's writes and reads need (checkListenersRepoWrite,
// checkListenersRepoReadVersion), hold before the common paths are written. useListenerRows gives the views.
func newStorageSameIdListenersTest(t *testing.T, common map[string]string) *storageSameIdTest {
	t.Helper()
	return newStorageSameIdTestOf(t, common, true)
}

// newStorageSameIdTest's construction, of a listeners repo where listeners holds.
func newStorageSameIdTestOf(t *testing.T, common map[string]string, listeners bool) *storageSameIdTest {
	t.Helper()
	world := newEvsTestWorld(t)
	if listeners {
		world.config.repo.Kind = protocol.RepoKind_REPO_KIND_LISTENERS
		storageSameIdAdmitRow(world, world.signer.sidecarId)
	}
	source, sourceStore := storageClashTestWriter(t, world)
	for _, path := range slices.Sorted(maps.Keys(common)) {
		if _, err := source.write(t, path, []byte(common[path])); err != nil {
			t.Fatal(err)
		}
	}
	destination, destinationStore := storageClashTestWriter(t, storageClashTestCopyWorld(source.world))
	destination.server.know(slices.Collect(maps.Keys(common))...)
	test := &storageSameIdTest{storageClashTest: newStorageClashTest(t), source: source, destination: destination, listeners: listeners}
	test.storageClashTest.source, test.storageClashTest.destination = sourceStore, destinationStore
	test.sourceClient, test.destinationClient = source.test.client, destination.test.client
	repoId := source.world.repoId
	test.repos = []*SidecarMigrationRepo{{RepoId: repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "notes", Admin: true}}
	test.held = []*SidecarMigrationRepo{{RepoId: repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "notes"}}
	return test
}

// Writes content to path on writer's store, nil removing it, both stand-ins knowing its name.
func (self *storageSameIdTest) write(writer *evsTestWriter, path string, content []byte) {
	self.t.Helper()
	self.source.server.know(path)
	self.destination.server.know(path)
	if _, err := writer.write(self.t, path, content); err != nil {
		self.t.Fatal(err)
	}
}

// Requires path to read content from writer's store.
func storageSameIdRequire(t *testing.T, writer *evsTestWriter, path string, content string) {
	t.Helper()
	got, _, err := writer.read(t, path)
	if err != nil || string(got) != content {
		t.Fatalf("%s reads %q, %v; wanted %q", path, got, err, content)
	}
}

// D-TEST-20's first case: the source's history extends the destination's head, as an export restored into its own
// store; no clash, and only the later versions move, the destination's repo keeping its history below them.
func TestStorageMigrateClashSameIdExtendsMovesOnlyLaterVersions(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"notes/a.txt": "a at the fork", "notes/b.txt": "b at the fork"})
	forkHead, _ := test.destination.world.head()
	test.write(test.source, "notes/a.txt", []byte("a past the fork"))
	test.write(test.source, "notes/a.txt", []byte("a twice past the fork"))
	test.write(test.source, "notes/c.txt", []byte("c, new past the fork"))
	test.write(test.source, "notes/b.txt", nil)
	engine := test.engine()
	test.propose(engine)
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err != nil || migration.State != SidecarMigrationDone {
		t.Fatalf("the move: %v, %v", migration, err)
	}
	repo := migration.Repos[0]
	if len(migration.Clashes) != 0 || repo.SameId != StorageMigrateSameIdExtends || repo.Step != SidecarMigrationStepFreed {
		t.Fatalf("same id %s at %s with %d clashes", repo.SameId, repo.Step, len(migration.Clashes))
	}
	if len(repo.Forks) != 1 || repo.Forks[0].Version != forkHead {
		t.Fatalf("forks %+v, the common head %d", repo.Forks, forkHead)
	}
	storageSameIdRequire(t, test.destination, "notes/a.txt", "a twice past the fork")
	storageSameIdRequire(t, test.destination, "notes/c.txt", "c, new past the fork")
	if _, _, err := test.destination.read(t, "notes/b.txt"); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("the removal did not move: %v", err)
	}
	history, err := test.destination.repo.History(t.Context(), &EvsReadArgs{Path: "notes/a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Versions) != 3 || history.Versions[2].CommitVersion > forkHead {
		t.Fatalf("the destination's a.txt holds %d versions", len(history.Versions))
	}
	if calls := test.storageClashTest.source.callsOf(repo.RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_MOVED"}) {
		t.Fatalf("the source: %v", calls)
	}
	if calls := test.storageClashTest.destination.callsOf(repo.RepoId); len(calls) != 0 {
		t.Fatalf("the destination's repo was placed or moved: %v", calls)
	}
}

// Gives sidecarId a standing admission row in world's config, as a listeners repo's writer needs one
// (listenersRepoWriter).
func storageSameIdAdmitRow(world *evsTestWorld, sidecarId Id) {
	config := world.config
	config.stateLock.Lock()
	defer config.stateLock.Unlock()
	if config.rows == nil {
		config.rows = map[Id]*bridge.SidecarRow{}
	}
	config.rows[sidecarId] = &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), AdmittedAt: 1}
}

// Branches the initially common config into two independently readable listener views.
func (self *storageSameIdTest) useListenerRows() {
	self.listeners = true
	config := self.source.world.config
	config.repo.Kind = protocol.RepoKind_REPO_KIND_LISTENERS
	self.destination.world.config = &evsTestConfig{
		identityKeys: maps.Clone(config.identityKeys), writers: slices.Clone(config.writers), readers: slices.Clone(config.readers),
		repo: proto.Clone(config.repo).(*protocol.AclRepo), rows: maps.Clone(config.rows),
	}
	storageClashTestListenerAcl(self.sourceClient, self.source.world.repoId, true)
	storageClashTestListenerAcl(self.destinationClient, self.destination.world.repoId, false)
	self.checkListenerData = self.checkListenerTransfer
}

// These stores have exactly one shared file ref by construction. Compare each signed head with the store's
// independent inventory, check the agreed prefix, then read back the mover's file before authorizing release.
func (self *storageSameIdTest) checkListenerTransfer(ctx context.Context, migrationId Id, repo *SidecarMigrationRepo, targetId Id, route storageMigrateRoute) error {
	if self.migrationId != migrationId || repo.RepoId != self.source.world.repoId || targetId != self.destination.world.repoId ||
		route != storageMigrateRouteExtends && route != storageMigrateRoutePrefix || len(repo.Forks) != 1 {
		return ErrStorageMigrationIncomplete
	}
	fork := repo.Forks[0]
	if fork.RefId != self.source.world.refId || fork.RefId != self.destination.world.refId ||
		fork.Kind != protocol.EvsRefKind_EVS_REF_SHARED || fork.Mode != protocol.EvsRefMode_EVS_REF_FILE ||
		fork.Version != min(fork.SourceVersion, fork.DestinationVersion) ||
		(route == storageMigrateRouteExtends) != (fork.SourceVersion > fork.Version) {
		return ErrStorageMigrationIncomplete
	}
	for _, writer := range []*evsTestWriter{self.source, self.destination} {
		version, chain := writer.world.head()
		if version == 0 {
			continue
		}
		head, err := writer.repo.readHeadAlone(ctx, fork.RefId, true)
		if err != nil {
			return err
		}
		if head.Version != version || head.Chain != chain || head.Gap {
			return ErrStorageMigrationIncomplete
		}
	}
	if repo.Step != SidecarMigrationStepForked && repo.Step != SidecarMigrationStepMerged {
		// The destination can still advance before the engine reforks after cutting.
		return nil
	}
	from, _ := self.source.world.head()
	to, _ := self.destination.world.head()
	if from != fork.SourceVersion || to < fork.DestinationVersion ||
		repo.Step == SidecarMigrationStepForked && to != fork.DestinationVersion ||
		fork.Version > 0 && self.source.world.commits[fork.Version-1].chain != self.destination.world.commits[fork.Version-1].chain {
		return ErrStorageMigrationIncomplete
	}
	if repo.Step == SidecarMigrationStepForked || route == storageMigrateRoutePrefix {
		return nil
	}
	me := self.destinationClient.args.Identity().SidecarId
	path := ListenersFilePath(me)
	if self.source.world.paths[path] == nil {
		if to != fork.DestinationVersion {
			return ErrStorageMigrationIncomplete
		}
		return nil
	}
	source, signer, err := self.source.read(self.t, path)
	if err != nil || signer.SignerSidecarId != me {
		return ErrStorageMigrationIncomplete
	}
	destination, signer, err := self.destination.read(self.t, path)
	if err != nil || signer.SignerSidecarId != me || !bytes.Equal(source, destination) {
		return ErrStorageMigrationIncomplete
	}
	return nil
}

// A listeners repo with a later file on the source. Both catalogs omit the kind as an older inventory can.
func newStorageListenerExtensionTest(t *testing.T) *storageSameIdTest {
	t.Helper()
	test := newStorageSameIdTest(t, nil)
	test.write(test.source, "s/"+evsTestId("another device").String(), []byte("another device's file"))
	test.useListenerRows()
	test.repos[0].Kind = protocol.RepoKind_REPO_KIND_UNSPECIFIED
	test.held[0].Kind = protocol.RepoKind_REPO_KIND_UNSPECIFIED
	test.merges = NewStorageMergeRegistry()
	return test
}

// A listener extension runs its registered handler after the cut, using both original clients and the recorded fork.
// A kill after the handler resumes at release without replaying any file.
func TestStorageMigrateClashSameIdExtendsListeners(t *testing.T) {
	test := newStorageListenerExtensionTest(t)
	test.repos[0].Admin = false
	id := test.repos[0].RepoId
	calls := 0
	test.merges.Register(protocol.RepoKind_REPO_KIND_LISTENERS, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		calls += 1
		if args.Kind != protocol.RepoKind_REPO_KIND_LISTENERS || args.MigrationId != test.migrationId || args.KeepBoth ||
			args.Source.Client() != test.sourceClient || args.Destination.Client() != test.destinationClient ||
			args.Source.RepoId() != id || args.Destination.RepoId() != id || args.Targets[id] != id ||
			len(args.Forks) != 1 || args.Forks[0].Version != 0 || args.Forks[0].SourceVersion != 1 {
			t.Fatalf("listeners handler received %+v", args)
		}
		if moves := test.storageClashTest.source.callsOf(id); !slices.Equal(moves, []string{"move EVS_REPO_MOVING"}) {
			t.Fatalf("source before the handler: %v", moves)
		}
		return &StorageMergeResult{}, nil
	})
	engine := test.engine()
	// The ordinary clients can both expose this device's current follower. Neither that pair nor the ordinary
	// catalog can establish the destination's standing listener row.
	engine.args.Client = func(context.Context, StorageStoreRef) (*EvsClient, error) { return test.sourceClient, nil }
	engine.args.Repos = func(context.Context, StorageStoreRef) ([]*SidecarMigrationRepo, error) {
		t.Fatal("the run used the ordinary catalog for a listener extension")
		return nil, nil
	}
	test.propose(engine)
	test.kill = StorageMigrateBarrierMerge
	if _, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
		t.Fatalf("kill before release: %v", err)
	}
	current := test.destinationClient.args.Config
	test.destinationClient.args.Config = func() GkmAuthView { return &evsTestConfig{} }
	paused, err := test.engine().Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if !errors.Is(err, ErrStorageMigrationIncomplete) || paused.State != SidecarMigrationPaused ||
		paused.Repos[0].Step != SidecarMigrationStepMerged || calls != 1 || len(test.storageClashTest.source.moves()) != 1 {
		t.Fatalf("a missing destination row after the handler: %+v, %v", paused, err)
	}
	test.destinationClient.args.Config = current
	acl := current().(*storageClashTestListenerView).fixture
	acl.admission(test.destinationClient.args.Identity().SidecarId).Row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	done, err := test.engine().Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || done.Repos[0].SameId != StorageMigrateSameIdExtends || calls != 1 {
		t.Fatalf("listeners migration: %+v, %v, %d handler calls", done, err, calls)
	}
	if posted, _ := test.destination.server.sentCounts(); posted != 0 {
		t.Fatal("the engine replayed a listener file outside its handler")
	}
	if moves := test.storageClashTest.source.callsOf(id); !slices.Equal(moves, []string{"move EVS_REPO_MOVING", "move EVS_REPO_MOVED"}) {
		t.Fatalf("source after resume: %v", moves)
	}
}

// An older prefix can be saved after a generic merge without recording its kind. The ordinary clients may
// share a missing or stale row. Only independently selected, matching standing rows can rule out listeners.
func TestStorageMigrateClashUntypedMergedPrefixRequiresClassification(t *testing.T) {
	const general = protocol.RepoKind_REPO_KIND_GENERAL
	for _, evidence := range []string{"missing rows", "stale ordinary rows", "no provider", "unknown kind", "other repo", "listeners", "general"} {
		func(t *testing.T) {
			test := newStorageClashTest(t)
			source := test.sourceRepo("legacy", general, "legacy", 10)
			target := test.heldRepo("legacy", general, "legacy")
			target.RepoId = source.RepoId
			switch evidence {
			case "missing rows", "stale ordinary rows":
				test.sourceClient.args.Config = func() GkmAuthView { return &evsTestConfig{} }
				test.destinationClient.args.Config = func() GkmAuthView { return &evsTestConfig{} }
			case "unknown kind":
				target.Kind = protocol.RepoKind_REPO_KIND_UNSPECIFIED
				storageClashTestInboxRows(test)
			case "other repo":
				storageClashTestInboxRows(test)
				other := &protocol.AclRepo{RepoId: evsTestId("different").Bytes(), Kind: general}
				test.destinationClient.args.Config = func() GkmAuthView { return &evsTestConfig{repo: other} }
			case "listeners":
				source.Kind, target.Kind = protocol.RepoKind_REPO_KIND_LISTENERS, protocol.RepoKind_REPO_KIND_LISTENERS
				storageClashTestInboxRows(test)
			default:
				storageClashTestInboxRows(test)
			}
			source.Kind = protocol.RepoKind_REPO_KIND_UNSPECIFIED
			engine := test.engine()
			test.propose(engine)
			saved, err := engine.Get(test.migrationId)
			if err != nil {
				t.Fatal(err)
			}
			saved.State, saved.Detected, saved.Destination = SidecarMigrationRunning, true, &saved.Destinations[0]
			saved.Repos[0].Step, saved.Repos[0].SameId = SidecarMigrationStepMerged, StorageMigrateSameIdPrefix
			if err := engine.save(saved); err != nil {
				t.Fatal(err)
			}
			test.source.states[evsUrlId(source.RepoId)] = protocol.EvsRepoState_EVS_REPO_MOVING
			resumed := test.engine()
			if evidence != "missing rows" {
				ordinary := newEvsTestClient(t, test.source, newEvsTestStore(t)).client
				stale := &evsTestConfig{repo: &protocol.AclRepo{RepoId: source.RepoId.Bytes(), Kind: general}}
				ordinary.args.Config = func() GkmAuthView { return stale }
				resumed.args.Client = func(context.Context, StorageStoreRef) (*EvsClient, error) { return ordinary, nil }
			}
			if evidence == "no provider" {
				resumed.openListenerStores = nil
			}
			migration, err := resumed.Resume(t.Context(), test.migrationId, SidecarActConfirmed)
			moves := test.source.callsOf(source.RepoId)
			if evidence == "general" {
				if err != nil || migration.State != SidecarMigrationDone || !slices.Equal(moves, []string{"move EVS_REPO_MOVED"}) {
					t.Fatalf("confirmed nonlistener prefix: %+v, %v, %v", migration, err, moves)
				}
				return
			}
			if !errors.Is(err, ErrStorageMigrationIncomplete) || migration.State != SidecarMigrationPaused ||
				migration.Repos[0].Step != SidecarMigrationStepMerged || len(moves) != 0 || len(test.destination.callsOf(source.RepoId)) != 0 {
				t.Fatalf("unproven legacy prefix: %+v, %v, %v", migration, err, moves)
			}
		}(t)
	}
}

// A verified prefix leaves the destination untouched. A standing reader can confirm its signed head.
func TestStorageMigrateClashListenersPrefixReadOnlyDestination(t *testing.T) {
	path := ListenersFilePath(newEvsTestSigner("world writer").sidecarId)
	test := newStorageSameIdTest(t, map[string]string{path: "common"})
	test.useListenerRows()
	test.repos[0].Kind, test.held[0].Kind = protocol.RepoKind_REPO_KIND_LISTENERS, protocol.RepoKind_REPO_KIND_LISTENERS
	acl := test.destinationClient.args.Config().(*storageClashTestListenerView).fixture
	acl.admission(test.destinationClient.args.Identity().SidecarId).Row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	test.merges = NewStorageMergeRegistry()
	engine := test.engine()
	test.propose(engine)
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err != nil || migration.State != SidecarMigrationDone || migration.Repos[0].SameId != StorageMigrateSameIdPrefix {
		t.Fatalf("read-only prefix: %+v, %v", migration, err)
	}
	if posted, _ := test.destination.server.sentCounts(); posted != 0 || len(test.storageClashTest.destination.callsOf(test.repos[0].RepoId)) != 0 {
		t.Fatal("the authenticated prefix changed a read-only destination")
	}
}

// A missing destination singleton is not a new repo to place. Even an earlier repo in the run must stay put.
func TestStorageMigrateClashListenersMissingFromDestination(t *testing.T) {
	test := newStorageClashTest(t)
	first := test.sourceRepo("files", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	listeners := test.sourceRepo("listeners", protocol.RepoKind_REPO_KIND_LISTENERS, "", 10)
	storageClashTestInboxRows(test)
	engine := test.engine()
	test.propose(engine)
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if !errors.Is(err, ErrStorageMigrationIncomplete) || migration.State != SidecarMigrationPaused {
		t.Fatalf("missing destination listener: %+v, %v", migration, err)
	}
	for _, repo := range []*SidecarMigrationRepo{first, listeners} {
		if len(test.source.callsOf(repo.RepoId)) != 0 || len(test.destination.callsOf(repo.RepoId)) != 0 {
			t.Fatal("a mixed run changed a repo without a standing destination listener")
		}
	}
}

// Even a prefix that looks identical in both listings needs authenticated preservation evidence.
func TestStorageMigrateClashListenersRequireDataBeforeCut(t *testing.T) {
	for _, relation := range []StorageMigrateSameId{StorageMigrateSameIdExtends, StorageMigrateSameIdPrefix} {
		func(t *testing.T) {
			test := newStorageSameIdTest(t, map[string]string{"s/" + evsTestId("other").String(): "common"})
			test.useListenerRows()
			if relation == StorageMigrateSameIdExtends {
				test.write(test.source, ListenersFilePath(test.source.world.signer.sidecarId), []byte("later"))
			}
			test.repos[0].Kind, test.held[0].Kind = protocol.RepoKind_REPO_KIND_LISTENERS, protocol.RepoKind_REPO_KIND_LISTENERS
			test.merges = NewStorageMergeRegistry()
			test.merges.Register(test.repos[0].Kind, func(context.Context, *StorageMergeArgs) (*StorageMergeResult, error) {
				t.Fatal("the handler ran on an unauthenticated inventory")
				return nil, nil
			})
			test.checkListenerData = nil
			engine := test.engine()
			test.propose(engine)
			migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
			if !errors.Is(err, ErrStorageMigrationIncomplete) || migration.State != SidecarMigrationPaused || migration.Repos[0].SameId != relation {
				t.Fatalf("unverified inventories: %+v, %v", migration, err)
			}
			if posted, _ := test.destination.server.sentCounts(); posted != 0 || len(test.storageClashTest.source.moves()) != 0 {
				t.Fatal("the source or destination changed without data evidence")
			}
		}(t)
	}
}

// An older generic replay, a vanished proof provider and a handler that lost the mover's file
// must all leave a stopped source intact. None may rerun the handler to manufacture a receipt.
func TestStorageMigrateClashListenersMergedRequiresPreservation(t *testing.T) {
	for _, missing := range []string{"legacy marker", "provider", "destination file"} {
		func(t *testing.T) {
			test := newStorageListenerExtensionTest(t)
			if missing == "destination file" {
				test.write(test.source, ListenersFilePath(test.source.world.signer.sidecarId), []byte("this device's file"))
			}
			calls := 0
			test.merges.Register(protocol.RepoKind_REPO_KIND_LISTENERS, func(context.Context, *StorageMergeArgs) (*StorageMergeResult, error) {
				calls += 1
				return &StorageMergeResult{}, nil
			})
			engine := test.engine()
			test.propose(engine)
			test.kill = StorageMigrateBarrierMerge
			if _, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
				t.Fatalf("kill before release: %v", err)
			}
			saved, err := engine.Get(test.migrationId)
			if err != nil || !saved.Repos[0].ListenerMergeApplied {
				t.Fatalf("missing listener checkpoint: %+v, %v", saved, err)
			}
			switch missing {
			case "legacy marker":
				saved.Repos[0].ListenerMergeApplied = false
				if err := engine.save(saved); err != nil {
					t.Fatal(err)
				}
			case "provider":
				test.checkListenerData = nil
			}
			migration, err := test.engine().Resume(t.Context(), test.migrationId, SidecarActConfirmed)
			if !errors.Is(err, ErrStorageMigrationIncomplete) || migration.State != SidecarMigrationPaused ||
				migration.Repos[0].Step != SidecarMigrationStepMerged || calls != 1 {
				t.Fatalf("unproven listener release: %+v, %v, %d handler calls", migration, err, calls)
			}
			if moves := test.storageClashTest.source.callsOf(test.repos[0].RepoId); !slices.Equal(moves, []string{"move EVS_REPO_MOVING"}) {
				t.Fatalf("source without evidence: %v", moves)
			}
		}(t)
	}
}

// Effective listener authority can change between detecting an extension and cutting its source.
func TestStorageMigrateClashListenersRequireAuthorityBeforeCut(t *testing.T) {
	for _, change := range []string{"source consent lost", "source missing admission signer", "destination read only", "destination suspended"} {
		func(t *testing.T) {
			test := newStorageListenerExtensionTest(t)
			test.merges.Register(protocol.RepoKind_REPO_KIND_LISTENERS, func(context.Context, *StorageMergeArgs) (*StorageMergeResult, error) {
				t.Fatal("the handler ran after authority changed")
				return nil, nil
			})
			detected := false
			test.detected = func() {
				detected = true
				client := test.destinationClient
				if change == "source consent lost" || change == "source missing admission signer" {
					client = test.sourceClient
				}
				fixture := client.args.Config().(*storageClashTestListenerView).fixture
				id := client.args.Identity().SidecarId
				switch change {
				case "source consent lost":
					fixture.admission(id).Row.Capabilities = 0
				case "source missing admission signer":
					fixture.admission(id).Row.AdmissionSigners = nil
				case "destination read only":
					fixture.admission(id).Row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
				case "destination suspended":
					fixture.rows.Suspensions = []*protocol.AclSuspension{{Subject: id.Bytes()}}
				}
			}
			engine := test.engine()
			test.propose(engine)
			migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
			if !detected {
				t.Fatalf("migration stopped before the authority change: %v", err)
			}
			if !errors.Is(err, ErrSidecarActNoAuthority) || migration.State != SidecarMigrationPaused {
				t.Fatalf("after %s: %+v, %v", change, migration, err)
			}
			if posted, _ := test.destination.server.sentCounts(); posted != 0 || len(test.storageClashTest.source.moves()) != 0 {
				t.Fatal("the source or destination changed without authority")
			}
		}(t)
	}
}

// An endpoint swap, a source-only follower and missing trusted store anchors are insufficient for a listener run.
func TestStorageMigrateClashListenersRequireIndependentCatalogs(t *testing.T) {
	for _, missing := range []string{"provider", "independent follower", "trusted Genesis"} {
		func(t *testing.T) {
			test := newStorageListenerExtensionTest(t)
			test.merges.Register(protocol.RepoKind_REPO_KIND_LISTENERS, func(context.Context, *StorageMergeArgs) (*StorageMergeResult, error) {
				t.Fatal("an unverified listener handler ran")
				return nil, nil
			})
			engine := test.engine()
			switch missing {
			case "provider":
				engine.openListenerStores = nil
			case "independent follower":
				test.destinationClient.args.Config = test.sourceClient.args.Config
			case "trusted Genesis":
				var sidecar *Sidecar
				engine.openListenerStores = sidecar.openMigrationListenerStores
			}
			test.propose(engine)
			if _, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationIncomplete) {
				t.Fatalf("missing %s: %v", missing, err)
			}
			if posted, _ := test.destination.server.sentCounts(); posted != 0 || len(test.storageClashTest.source.moves()) != 0 {
				t.Fatal("the source or destination changed before the selected policies verified")
			}
		}(t)
	}
}

// With no listener handler the person can only leave the repo on its source, even if the histories agree so far.
func TestStorageMigrateClashListenersExtensionWithoutHandler(t *testing.T) {
	test := newStorageListenerExtensionTest(t)
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	clash := storageClashTestClashOf(t, migration, test.repos[0])
	if clash.Reason != SidecarMigrationClashSameId || clash.Kind != protocol.RepoKind_REPO_KIND_LISTENERS ||
		!slices.Equal(clash.Choices, []SidecarMigrationResolution{SidecarMigrationSkip}) {
		t.Fatalf("listeners clash: %+v", clash)
	}
	if posted, _ := test.destination.server.sentCounts(); posted != 0 || len(test.storageClashTest.source.moves()) != 0 {
		t.Fatal("the source or destination changed without a listener handler")
	}
}

// A saved listener extension cannot cut the source if either store's verified row no longer matches.
func TestStorageMigrateClashListenersExtensionRechecksBothStores(t *testing.T) {
	for _, side := range []string{"source", "destination"} {
		func(t *testing.T) {
			test := newStorageListenerExtensionTest(t)
			test.merges.Register(protocol.RepoKind_REPO_KIND_LISTENERS, func(context.Context, *StorageMergeArgs) (*StorageMergeResult, error) {
				t.Fatal("a handler ran with mismatched stores")
				return nil, nil
			})
			engine := test.engine()
			test.propose(engine)
			test.kill = StorageMigrateBarrierDetect
			if _, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
				t.Fatalf("kill after detection: %v", err)
			}
			client := test.sourceClient
			if side == "destination" {
				client = test.destinationClient
			}
			client.args.Config = func() GkmAuthView {
				return &evsTestConfig{repo: &protocol.AclRepo{RepoId: test.repos[0].RepoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}}
			}
			if _, err := test.engine().Resume(t.Context(), test.migrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationIncomplete) {
				t.Fatalf("mismatched %s on resume: %v", side, err)
			}
			if posted, _ := test.destination.server.sentCounts(); posted != 0 || len(test.storageClashTest.source.moves()) != 0 {
				t.Fatal("the source or destination changed after its listener row changed")
			}
		}(t)
	}
}

// D-TEST-20's prefix: the destination's history contains the source's, as after a store moved back up within a
// grace; nothing moves, and the source is freed.
func TestStorageMigrateClashSameIdPrefixMovesNothing(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"notes/a.txt": "a at the fork"})
	test.write(test.destination, "notes/a.txt", []byte("a moved on in the destination"))
	head, _ := test.destination.world.head()
	posted, _ := test.destination.server.sentCounts()
	engine := test.engine()
	test.propose(engine)
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err != nil || migration.State != SidecarMigrationDone || migration.Repos[0].SameId != StorageMigrateSameIdPrefix {
		t.Fatalf("the move: %v, %v", migration, err)
	}
	if after, _ := test.destination.world.head(); after != head {
		t.Fatalf("the destination's head moved from %d to %d", head, after)
	}
	if after, _ := test.destination.server.sentCounts(); after != posted {
		t.Fatal("a push reached the destination")
	}
	storageSameIdRequire(t, test.destination, "notes/a.txt", "a moved on in the destination")
	if calls := test.storageClashTest.source.callsOf(migration.Repos[0].RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_MOVED"}) {
		t.Fatalf("the source: %v", calls)
	}
}

// D-TEST-20's other case: both moved past their common head; a clash offering merge and skip alone, whose merge
// replays the source's versions as this device's writes, a file both changed keeping both.
func TestStorageMigrateClashSameIdDivergedOffersMergeOrSkip(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"notes/report.txt": "the report at the fork", "notes/plan.md": "the plan at the fork"})
	test.write(test.source, "notes/report.txt", []byte("the source's report"))
	test.write(test.source, "notes/plan.md", []byte("the source's plan"))
	test.write(test.source, "notes/new.txt", []byte("a file the source made"))
	test.write(test.destination, "notes/report.txt", []byte("the destination's report"))
	test.write(test.destination, "notes/own.txt", []byte("a file the destination made"))
	test.destination.server.know("notes/report (Pixel).txt")
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	repo := migration.Repos[0]
	clash := storageClashTestClashOf(t, migration, repo)
	if clash.Reason != SidecarMigrationClashDiverged || !slices.Equal(clash.Choices, []SidecarMigrationResolution{SidecarMigrationMerge, SidecarMigrationSkip}) ||
		clash.WithRepoId == nil || *clash.WithRepoId != repo.RepoId || repo.SameId != StorageMigrateSameIdDiverged {
		t.Fatalf("the clash: %s, %v", clash.Reason, clash.Choices)
	}
	if _, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationKeepBoth), SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("keep both of one id: %v", err)
	}
	done, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the merge: %v, %v", done, err)
	}
	storageSameIdRequire(t, test.destination, "notes/report.txt", "the destination's report")
	storageSameIdRequire(t, test.destination, "notes/report (Pixel).txt", "the source's report")
	storageSameIdRequire(t, test.destination, "notes/plan.md", "the source's plan")
	storageSameIdRequire(t, test.destination, "notes/new.txt", "a file the source made")
	storageSameIdRequire(t, test.destination, "notes/own.txt", "a file the destination made")
	if calls := test.storageClashTest.source.callsOf(repo.RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_MOVED"}) {
		t.Fatalf("the source: %v", calls)
	}
}

// Equal contents with different modes are distinct file versions when a same-id merge replays a clash.
func TestStorageMigrateClashSameIdKeepsDifferingFileModes(t *testing.T) {
	const filePath = "tool.sh"
	const besidePath = "tool (Pixel).sh"
	const script = "#!/bin/sh\n"
	test := newStorageSameIdTest(t, map[string]string{filePath: "# original\n"})
	_, err := test.source.repo.Write(t.Context(), &EvsWriteArgs{
		Path: filePath, Content: strings.NewReader(script), Size: int64(len(script)), Mode: EvsGitModeExecutable,
	})
	if err != nil {
		t.Fatal(err)
	}
	test.write(test.destination, filePath, []byte(script))
	test.destination.server.know(besidePath)
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	clash := storageClashTestClashOf(t, migration, migration.Repos[0])
	done, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the merge: %v, %v", done, err)
	}
	for file, mode := range map[string]uint32{filePath: EvsGitModeFile, besidePath: EvsGitModeExecutable} {
		got, info, err := test.destination.read(t, file)
		if err != nil || string(got) != script || info.Mode != mode {
			t.Fatalf("%s reads %q with metadata %+v, %v; wanted %q and mode %o", file, got, info, err, script, mode)
		}
	}
}

// Matching an earlier version on resume preserves the distinct versions before its contents recur.
func TestStorageMigrateClashSameIdResumePreservesRepeatedContent(t *testing.T) {
	const filePath = "notes.txt"
	test := newStorageSameIdTest(t, map[string]string{filePath: "at the fork"})
	fork, _ := test.destination.world.head()
	test.write(test.source, filePath, []byte("repeated contents"))
	test.write(test.source, filePath, []byte("intermediate contents"))
	test.write(test.source, filePath, []byte("repeated contents"))
	test.write(test.destination, filePath, []byte("repeated contents"))
	args := &StorageMergeArgs{
		Source: test.source.repo, Destination: test.destination.repo, Store: test.records,
		Forks: []*StorageMigrateFork{{RefId: test.source.world.refId, Version: fork}},
	}
	result, err := storageMigrateReplay(t.Context(), args)
	if err != nil || result.Written != 2 {
		t.Fatalf("resuming after the first write: %+v, %v", result, err)
	}
	history, err := test.destination.repo.History(t.Context(), &EvsReadArgs{Path: filePath})
	if err != nil || len(history.Versions) != 4 {
		t.Fatalf("the replayed history: %+v, %v", history, err)
	}
	out := &bytes.Buffer{}
	_, err = test.destination.repo.ReadVersion(t.Context(), &EvsReadArgs{Path: filePath, Version: history.Versions[1].Version}, out)
	if err != nil || out.String() != "intermediate contents" {
		t.Fatalf("the version between repeated contents: %q, %v", out.String(), err)
	}
	result, err = storageMigrateReplay(t.Context(), args)
	if err != nil || result.Written != 0 {
		t.Fatalf("resuming after all versions were written: %+v, %v", result, err)
	}
}

// More versions of one path past the fork than one History lists all move, and a rerun after a kill goes on where the
// last run stopped.
func TestStorageMigrateReplaysMoreVersionsThanOneHistory(t *testing.T) {
	const filePath = "notes.txt"
	test := newStorageSameIdTest(t, map[string]string{filePath: "at the fork"})
	fork, _ := test.destination.world.head()
	for version := range 11 {
		test.write(test.source, filePath, []byte(fmt.Sprintf("version %d", version)))
	}
	for version := range 5 {
		test.write(test.destination, filePath, []byte(fmt.Sprintf("version %d", version)))
	}
	for _, writer := range []*evsTestWriter{test.source, test.destination} {
		writer.test.client.settings.HistoryVersionCount = 4
	}
	args := &StorageMergeArgs{
		Source: test.source.repo, Destination: test.destination.repo, Store: test.records,
		Forks: []*StorageMigrateFork{{RefId: test.source.world.refId, Version: fork}},
	}
	for run, written := range []int{6, 0} {
		result, err := storageMigrateReplay(t.Context(), args)
		if err != nil || result.Written != written {
			t.Fatalf("run %d: %+v, %v", run+1, result, err)
		}
		storageSameIdRequire(t, test.destination, filePath, "version 10")
	}
}

// A store that is away as the run opens it leaves the move paused and says why, and the resume with it back goes on.
func TestStorageMigrateStoreAwayAsTheRunOpensPauses(t *testing.T) {
	test := newStorageClashTest(t)
	test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	engine := test.engine()
	test.propose(engine)
	client := engine.args.Client
	engine.args.Client = func(context.Context, StorageStoreRef) (*EvsClient, error) {
		return nil, fmt.Errorf("open the store: %w", &EvsHolderOfflineError{HolderId: test.pixel, Holder: "nas", Err: errors.New("no listener")})
	}
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if _, offline := EvsHolderOfflineOf(err); !offline || migration.State != SidecarMigrationPaused || migration.Error == "" {
		t.Fatalf("a start with the store away: %+v, %v", migration, err)
	}
	if kept, err := engine.Get(test.migrationId); err != nil || kept.State != SidecarMigrationPaused || kept.Error != migration.Error {
		t.Fatalf("the record of it: %+v, %v", kept, err)
	}
	engine.args.Client = client
	if migration, err := engine.Resume(t.Context(), test.migrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageClashOpen) || migration.State != SidecarMigrationClashed {
		t.Fatalf("the resume with the store back: %+v, %v", migration, err)
	}
}

// A repo whose keys got no answer from gkm is tried again, so a move whose network goes in that step pauses as it does
// in any other. A client that has no gkm at all is not.
func TestStorageMigrateTriesARepoAgainWhereGkmGaveNoAnswer(t *testing.T) {
	if err := fmt.Errorf("repo %s, toward placed: %w", NewId(), gkmUnanswered("the re-form")); !StoreUnanswered(err) {
		t.Errorf("a lost answer ends the move: %v", err)
	}
	if StoreUnanswered(ErrGkmUnavailable) {
		t.Error("a client without gkm is asked again")
	}
}

// A repo that extended the destination at its detection, whose destination took a write of the same path before the
// cut, reopens as a diverged clash, its source back to active, nothing written.
func TestStorageMigrateClashSameIdDestinationMovedReopensDiverged(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"notes/a.txt": "a at the fork"})
	test.write(test.source, "notes/a.txt", []byte("a past the fork"))
	test.detected = func() {
		test.detected = nil
		test.write(test.destination, "notes/a.txt", []byte("the destination's a, after the detection"))
	}
	engine := test.engine()
	test.propose(engine)
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err != nil || migration.State != SidecarMigrationClashed {
		t.Fatalf("the run: %v, %v", migration, err)
	}
	repo := migration.Repos[0]
	clash := storageClashTestClashOf(t, migration, repo)
	if clash.Reason != SidecarMigrationClashDiverged || !slices.Equal(clash.Choices, []SidecarMigrationResolution{SidecarMigrationMerge, SidecarMigrationSkip}) ||
		repo.Step != SidecarMigrationStepInventoried || repo.SameId != StorageMigrateSameIdDiverged {
		t.Fatalf("the reopened clash: %s, %v at %s", clash.Reason, clash.Choices, repo.Step)
	}
	if calls := test.storageClashTest.source.callsOf(repo.RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_ACTIVE"}) {
		t.Fatalf("the source: %v", calls)
	}
	storageSameIdRequire(t, test.destination, "notes/a.txt", "the destination's a, after the detection")
	// skip leaves the source where it is
	done, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationSkip), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || done.Repos[0].Step != SidecarMigrationStepSkipped {
		t.Fatalf("the skip: %v, %v", done, err)
	}
	storageSameIdRequire(t, test.source, "notes/a.txt", "a past the fork")
}
