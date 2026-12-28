// Who mirrors what, and `ur status`'s coverage lines (EVSB-M2-19; §11.13's durability and status rows), on the config
// test network's real state: a network-scope indexer designated for mirror keeps the team record and not a member's
// vault, the member's own indexer keeps that vault, a device with no designation mirrors nothing, and the lines name
// each repo this device mirrors, each kept repo no indexer keeps, a network no indexer mirrors, and each indexer with
// its services and newest sign. The sync, coverage and erasure clauses run end to end in
// sidecartest/evs_mirror_world_test.go.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network with a team record its owner's device reads, a member a's vault, a general repo, and the owner's device
// and a's laptop designated as indexers.
type evsMirrorTestNet struct {
	net         *testConfigNet
	laptopA     testConfigDevice
	memberA     Id
	teamRecord  Id
	vault       Id
	general     Id
	unwatched   Id
	designation map[Id][]protocol.IndexerService
}

func newEvsMirrorTestNet(t *testing.T) *evsMirrorTestNet {
	t.Helper()
	net := newTestConfigNet(t)
	memberA, laptopA := net.consentedMember("a")
	self := &evsMirrorTestNet{
		net: net, laptopA: laptopA, memberA: memberA,
		teamRecord: testConfigId("team record"), vault: testConfigId("a's vault"), general: testConfigId("general"),
		unwatched:   testConfigId("an unread ledger"),
		designation: map[Id][]protocol.IndexerService{},
	}
	// an owner-bound repo's owner is its creating device's member
	create := func(signer testConfigDevice, repoId Id, kind protocol.RepoKind) {
		net.mustPost(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
	}
	create(net.owner, self.teamRecord, protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	create(net.owner, self.general, protocol.RepoKind_REPO_KIND_GENERAL)
	// a ledger a's laptop made, which the owner's device does not read and a's member indexer does not keep
	create(laptopA, self.unwatched, protocol.RepoKind_REPO_KIND_RECORD)
	create(laptopA, self.vault, protocol.RepoKind_REPO_KIND_VAULT)
	for _, repoId := range []Id{self.teamRecord, self.general} {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: net.header(), RepoId: repoId.Bytes(), Subject: net.owner.sidecarId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
		})
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(net.owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false))
	net.mustPost(laptopA, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(laptopA, protocol.IndexerScope_INDEXER_SCOPE_MEMBER, false))
	return self
}

// Services as a config reader opens them: what the test set, mirror and search by default.
func (self *evsMirrorTestNet) services(indexer ConfigIndexer) ([]protocol.IndexerService, bool) {
	if services, ok := self.designation[indexer.SidecarId]; ok {
		return services, true
	}
	return []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_MIRROR, protocol.IndexerService_INDEXER_SERVICE_SEARCH}, true
}

func TestEvsMirrorPlanFollowsTheMirrorDesignations(t *testing.T) {
	test := newEvsMirrorTestNet(t)
	state := test.net.log.State()
	ownerPlan := EvsMirrorPlan(state, test.net.owner.sidecarId, test.services)
	if !slices.Contains(ownerPlan, test.teamRecord) || slices.Contains(ownerPlan, test.vault) || slices.Contains(ownerPlan, test.general) {
		t.Errorf("the network indexer keeps %v", ownerPlan)
	}
	if slices.Contains(ownerPlan, test.unwatched) {
		t.Errorf("the network indexer keeps a ledger it does not read: %v", ownerPlan)
	}
	laptopPlan := EvsMirrorPlan(state, test.laptopA.sidecarId, test.services)
	if !slices.Equal(laptopPlan, []Id{test.vault}) {
		t.Errorf("a's member indexer keeps %v, want its vault", laptopPlan)
	}
	// a designation whose services do not name the mirror, or that cannot be opened, keeps nothing
	test.designation[test.laptopA.sidecarId] = []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_SEARCH}
	if plan := EvsMirrorPlan(state, test.laptopA.sidecarId, test.services); len(plan) != 0 {
		t.Errorf("a search-only indexer keeps %v", plan)
	}
	unopened := func(indexer ConfigIndexer) ([]protocol.IndexerService, bool) { return nil, false }
	if plan := EvsMirrorPlan(state, test.net.owner.sidecarId, unopened); len(plan) != 0 {
		t.Errorf("services that cannot be opened keep %v", plan)
	}
	// a device with no designation mirrors nothing unasked
	other := test.net.device("a phone", test.memberA)
	if plan := EvsMirrorPlan(state, other.sidecarId, test.services); len(plan) != 0 {
		t.Errorf("an undesignated device keeps %v", plan)
	}
}

// Deleted history never reads as a fault to mend, nor hides one.
func TestEvsMirrorCoverageTextTellsDeletedHistoryFromAFault(t *testing.T) {
	for _, test := range []struct {
		reasons        []string
		droppedReasons []string
		want           string
	}{
		{want: "full"},
		{droppedReasons: []string{"d"}, want: "complete, except for deleted history: d"},
		{reasons: []string{"a", "b"}, want: "partial: a; b"},
		{reasons: []string{"a"}, droppedReasons: []string{"d"}, want: "partial: a; d"},
	} {
		if text := evsMirrorCoverageText(test.reasons, test.droppedReasons); text != test.want {
			t.Errorf("%q, want %q", text, test.want)
		}
	}
}

func TestEvsMirrorStatusLinesNameWhatIsAndIsNotMirrored(t *testing.T) {
	test := newEvsMirrorTestNet(t)
	state := test.net.log.State()
	signedAt := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	args := &EvsMirrorStatusArgs{
		State:     state,
		SidecarId: test.net.owner.sidecarId,
		Services:  test.services,
		NewestSign: func(sidecarId Id) (time.Time, bool) {
			return signedAt, sidecarId == test.laptopA.sidecarId
		},
		// this device keeps no mirror yet
		Mirror: func(repoId Id) *EvsMirror { return nil },
	}
	lines, err := EvsMirrorStatusLines(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(lines, "\n")
	want := []string{
		"coverage:   repo " + test.teamRecord.String() + " none: this device is designated to mirror it and holds no mirror",
		"unmirrored: repo " + test.unwatched.String() + " (record): no indexer designated for mirror keeps it",
		"indexer:    " + test.net.owner.sidecarId.String() + " (network scope): services mirror, search; no sign of it held",
		"indexer:    " + test.laptopA.sidecarId.String() + " (member scope): services mirror, search; newest sign 2026-11-01T12:00:00Z",
	}
	for _, line := range want {
		if !strings.Contains(text, line) {
			t.Errorf("no line %q in:\n%s", line, text)
		}
	}
	for _, repoId := range []Id{test.teamRecord, test.vault, test.general} {
		if strings.Contains(text, "unmirrored: repo "+repoId.String()) {
			t.Errorf("repo %s named unmirrored:\n%s", repoId, text)
		}
	}
	if strings.Contains(text, "no indexer is designated for mirror") {
		t.Errorf("a network with mirror indexers named as having none:\n%s", text)
	}
	// with no mirror designation anywhere, every kept repo is unmirrored and the network says so
	searchOnly := func(indexer ConfigIndexer) ([]protocol.IndexerService, bool) {
		return []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_SEARCH}, true
	}
	args.Services = searchOnly
	lines, err = EvsMirrorStatusLines(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	text = strings.Join(lines, "\n")
	for _, repoId := range []Id{test.teamRecord, test.vault, test.unwatched} {
		if !strings.Contains(text, "unmirrored: repo "+repoId.String()) {
			t.Errorf("repo %s not named unmirrored:\n%s", repoId, text)
		}
	}
	if strings.Contains(text, "unmirrored: repo "+test.general.String()) {
		t.Errorf("a general repo named unmirrored:\n%s", text)
	}
	if !strings.Contains(text, "unmirrored: network "+state.NetworkId().String()+": no indexer is designated for mirror") {
		t.Errorf("no network line:\n%s", text)
	}
	if strings.Contains(text, "coverage:") {
		t.Errorf("coverage named with no designation:\n%s", text)
	}
	if _, err := EvsMirrorStatusLines(t.Context(), &EvsMirrorStatusArgs{}); err == nil {
		t.Error("lines with no verified state")
	}
}

// Where no indexer is designated for mirror the lines say so once and call no repo covered, though indexers serve other
// services. With nothing reading the signs, no line says that none is held.
func TestEvsMirrorStatusLinesClaimNoCopyWhereNoneIsKept(t *testing.T) {
	test := newEvsMirrorTestNet(t)
	searchOnly := func(indexer ConfigIndexer) ([]protocol.IndexerService, bool) {
		return []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_SEARCH}, true
	}
	lines, err := EvsMirrorStatusLines(t.Context(), &EvsMirrorStatusArgs{
		State: test.net.log.State(), SidecarId: test.net.owner.sidecarId, Services: searchOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(lines, "\n")
	for _, want := range []string{
		"unmirrored: network " + test.net.log.State().NetworkId().String() + ": no indexer is designated for mirror",
		"indexer:    " + test.net.owner.sidecarId.String() + " (network scope): services search",
		"indexer:    " + test.laptopA.sidecarId.String() + " (member scope): services search",
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("not one line %q in:\n%s", want, text)
		}
	}
	for _, untrue := range []string{"coverage:", "designated to mirror it", "newest sign", "no sign of it"} {
		if strings.Contains(text, untrue) {
			t.Errorf("the lines say %q:\n%s", untrue, text)
		}
	}
}

func TestEvsMirrorKeepsTheConfigAndRecordClassKinds(t *testing.T) {
	for kind, kept := range map[protocol.RepoKind]bool{
		protocol.RepoKind_REPO_KIND_GENERAL:     false,
		protocol.RepoKind_REPO_KIND_RECORD:      true,
		protocol.RepoKind_REPO_KIND_CONFIG:      true,
		protocol.RepoKind_REPO_KIND_DIRECTORY:   true,
		protocol.RepoKind_REPO_KIND_TEAM_RECORD: true,
		protocol.RepoKind_REPO_KIND_MAILCFG:     true,
		protocol.RepoKind_REPO_KIND_VAULT:       true,
		protocol.RepoKind_REPO_KIND_MAILBOX:     true,
		protocol.RepoKind_REPO_KIND_SECRET:      true,
	} {
		if EvsMirrorKeptKind(kind) != kept {
			t.Errorf("%s kept: %v", kind, !kept)
		}
	}
}

func TestEvsMirrorSettingsRefuseNonPositiveBounds(t *testing.T) {
	for _, mutate := range []func(settings *EvsMirrorSettings){
		func(settings *EvsMirrorSettings) { settings.HeadLag = 0 },
		func(settings *EvsMirrorSettings) { settings.CheckMaxAge = -1 },
		func(settings *EvsMirrorSettings) { settings.DropUnlistedAge = 0 },
		func(settings *EvsMirrorSettings) { settings.CitedAskInterval = 0 },
		func(settings *EvsMirrorSettings) { settings.ReadObjectCount = 0 },
		func(settings *EvsMirrorSettings) { settings.ReadRangeCount = 0 },
		func(settings *EvsMirrorSettings) { settings.ReadRangeByteCount = 0 },
		func(settings *EvsMirrorSettings) { settings.MissingNameCount = 0 },
	} {
		settings := DefaultEvsMirrorSettings()
		mutate(settings)
		if _, err := NewEvsMirror(nil, Id{}, settings); err == nil {
			t.Errorf("settings %+v taken", settings)
		}
	}
}

// The record's view of the same state (RECORD-M3-10): the designated indexers, the network's `record` repos, and no
// coverage for a repo this device keeps no mirror of; with no state, unknown.
func TestRecordEvsMirrorViewReadsTheDesignations(t *testing.T) {
	test := newEvsMirrorTestNet(t)
	state := test.net.log.State()
	view := NewRecordEvsMirrorView(&RecordEvsMirrorViewArgs{
		State:    func() *ConfigState { return state },
		Services: test.services,
		Mirror:   func(repoId Id) *EvsMirror { return nil },
	})
	indexerIds, ok := view.Indexers()
	want := []Id{test.net.owner.sidecarId, test.laptopA.sidecarId}
	slices.SortFunc(want, func(a Id, b Id) int { return a.Cmp(b) })
	if !ok || !slices.Equal(indexerIds, want) {
		t.Fatalf("indexers %v, %t", indexerIds, ok)
	}
	if ledgerIds := view.Ledgers(); !slices.Equal(ledgerIds, []Id{test.unwatched}) {
		t.Fatalf("ledgers %v", ledgerIds)
	}
	if coverage, err := view.Coverage(t.Context(), test.teamRecord); coverage != nil || err != nil {
		t.Fatalf("coverage of a repo with no mirror: %v, %v", coverage, err)
	}
	// an indexer whose services name no mirror is not one
	test.designation[test.laptopA.sidecarId] = []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_SEARCH}
	if indexerIds, _ := view.Indexers(); !slices.Equal(indexerIds, []Id{test.net.owner.sidecarId}) {
		t.Fatalf("indexers %v with one serving search alone", indexerIds)
	}
	unknown := NewRecordEvsMirrorView(&RecordEvsMirrorViewArgs{})
	if _, ok := unknown.Indexers(); ok {
		t.Fatal("indexers known with no state")
	}
	if ledgerIds := unknown.Ledgers(); len(ledgerIds) != 0 {
		t.Fatalf("ledgers %v with no state", ledgerIds)
	}
}

// §7.9's personal network: one member, whose network-scope indexer keeps the config, which no row names, and the
// member's own repos; a second member ends that, and a deleted repo is neither kept nor named.
func TestEvsMirrorPlanCoversAPersonalNetworksOwnRepos(t *testing.T) {
	net := newTestConfigNet(t)
	vault, ledger := testConfigId("the owner's vault"), testConfigId("a ledger")
	for repoId, kind := range map[Id]protocol.RepoKind{vault: protocol.RepoKind_REPO_KIND_VAULT, ledger: protocol.RepoKind_REPO_KIND_RECORD} {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(net.owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false))
	services := (&evsMirrorTestNet{}).services
	state := net.log.State()
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	plan := EvsMirrorPlan(state, net.owner.sidecarId, services)
	if !slices.Contains(plan, configRepoId) || !slices.Contains(plan, vault) {
		t.Fatalf("a personal network's indexer keeps %v, want the config %s and the vault %s", plan, configRepoId, vault)
	}
	text := func(state *ConfigState, holderId *Id) string {
		lines, err := EvsMirrorStatusLines(t.Context(), &EvsMirrorStatusArgs{State: state, SidecarId: net.owner.sidecarId, Services: services, StoreHolderId: holderId})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(lines, "\n")
	}
	// the store's holder keeps no mirror of its own store, so its designation covers nothing
	held := text(state, &net.owner.sidecarId)
	if strings.Contains(held, "coverage:") || !strings.Contains(held, "unmirrored: repo "+vault.String()) || !strings.Contains(held, "holds the network's store") {
		t.Errorf("the store holder's lines:\n%s", held)
	}
	deleted := NewId()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: net.header(), RepoId: vault.Bytes(), DeletionId: deleted.Bytes()})
	state = net.log.State()
	if lines := text(state, nil); slices.Contains(EvsMirrorPlan(state, net.owner.sidecarId, services), vault) || strings.Contains(lines, vault.String()) {
		t.Errorf("a deleted repo is kept or named:\n%s", lines)
	}

	team := newEvsMirrorTestNet(t)
	if plan := EvsMirrorPlan(team.net.log.State(), team.net.owner.sidecarId, team.services); slices.Contains(plan, team.vault) {
		t.Errorf("a team's network indexer keeps a member's vault: %v", plan)
	}
}

// What becomes of a mirror whose repo its designation covers no longer (sidecar_mirrors.go's table).
func TestEvsMirrorFateNeedsTheStateToSayTheMirrorEnded(t *testing.T) {
	test := newEvsMirrorTestNet(t)
	net, laptop := test.net, test.laptopA.sidecarId
	now := time.UnixMilli(net.log.State().TimeMs())
	expect := func(what string, repoId Id, services EvsMirrorServicesFunction, at time.Time, want EvsMirrorFate) {
		t.Helper()
		if fate := evsMirrorFateAt(net.log.State(), laptop, repoId, services, false, at); fate != want {
			t.Errorf("%s: fate %d, want %d", what, fate, want)
		}
	}
	unopened := func(indexer ConfigIndexer) ([]protocol.IndexerService, bool) { return nil, false }
	expect("a designation that cannot be opened", test.vault, unopened, now, EvsMirrorPaused)
	expect("a repo the state does not hold", testConfigId("no such repo"), test.services, now, EvsMirrorPaused)
	expect("a repo read under a designation that does not name it", test.vault, test.services, now, EvsMirrorEnded)
	expect("a repo this device does not read", test.teamRecord, test.services, now, EvsMirrorGone)
	if fate := evsMirrorFateAt(net.log.State(), laptop, test.vault, unopened, true, now); fate != EvsMirrorEnded {
		t.Errorf("the store's own holder: fate %d", fate)
	}
	net.mustPost(test.laptopA, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: net.header(), RepoId: test.vault.Bytes(), DeletionId: NewId().Bytes()})
	deletedAt := time.UnixMilli(net.log.State().Repo(test.vault).GetDeletion().GetDeletedTimeMs())
	window := DefaultAclAccessLogSettings().RepoRestoreWindow
	expect("a deletion that can be undone", test.vault, test.services, deletedAt.Add(window), EvsMirrorPaused)
	expect("a deletion past its window", test.vault, test.services, deletedAt.Add(window+time.Millisecond), EvsMirrorGone)
}

// A host refuses a schedule that would never sync, check or stop asking, and one with no client, plan or clock.
func TestEvsMirrorHostRefusesAScheduleThatNeverRuns(t *testing.T) {
	args := func(change func(settings *EvsMirrorHostSettings)) *EvsMirrorHostArgs {
		settings := DefaultEvsMirrorHostSettings()
		change(settings)
		return &EvsMirrorHostArgs{
			Client: func() (*EvsClient, error) { return nil, errors.New("no client") }, Plan: func() *EvsMirrorHostPlan { return nil },
			Clock: newTestConfigClock(), Settings: settings,
		}
	}
	if _, err := NewEvsMirrorHost(t.Context(), args(func(*EvsMirrorHostSettings) {})); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(settings *EvsMirrorHostSettings){
		"no plan interval":        func(settings *EvsMirrorHostSettings) { settings.PlanInterval = 0 },
		"no sync interval":        func(settings *EvsMirrorHostSettings) { settings.SyncInterval = 0 },
		"no hint wait":            func(settings *EvsMirrorHostSettings) { settings.HintWait = 0 },
		"no check interval":       func(settings *EvsMirrorHostSettings) { settings.CheckInterval = 0 },
		"no retry wait":           func(settings *EvsMirrorHostSettings) { settings.RetryMinWait = 0 },
		"a retry bound too short": func(settings *EvsMirrorHostSettings) { settings.RetryMaxWait = settings.RetryMinWait - 1 },
	} {
		if _, err := NewEvsMirrorHost(t.Context(), args(change)); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bare := args(func(*EvsMirrorHostSettings) {})
	bare.Client = nil
	if _, err := NewEvsMirrorHost(t.Context(), bare); !errors.Is(err, errInvalidSettings) {
		t.Errorf("no client: %v", err)
	}
}

// A mirror that held a ref past an export keeps what it held once the export is read into a store in use, whether its
// own listing or a read is the first to meet the import, and however far that store goes on. With no driver's statement
// the lower head is the fork it was.
func TestEvsMirrorKeepsWhatAnImportTook(t *testing.T) {
	for _, signed := range []bool{true, false} {
		check := newEvsImportedTestCase(t)
		world := check.world
		device := check.device(t, newEvsTestStore(t))
		mirror, err := NewEvsMirror(device.client, world.repoId, nil)
		if err != nil {
			t.Fatal(err)
		}
		version, chain := world.head()
		if err := mirror.Store().RaiseRef(&EvsMirrorRef{RefId: world.refId, Version: version, Chain: chain, MirroredAt: device.clock.Now()}); err != nil {
			t.Fatal(err)
		}
		device.clock.advance(time.Minute)
		signer := check.admin
		if !signed {
			signer = nil
		}
		check.bringBack(t, signer)
		for _, laterPushes := range []int{0, 4} {
			for range laterPushes {
				world.push(&evsTestChange{path: "a.txt", content: []byte("a in the new store")})
			}
			if !signed && 0 < laterPushes {
				continue
			}
			result, err := mirror.Sync(t.Context())
			if err != nil || !slices.Equal(result.LowerRefIds, []Id{world.refId}) {
				t.Fatalf("a sync %d pushes past the import, signed %t: %+v %v", laterPushes, signed, result, err)
			}
			if held, ok, err := mirror.Store().Ref(world.refId); err != nil || !ok || held.Version != version || held.Chain != chain {
				t.Errorf("what the mirror holds %d pushes past the import: %+v %v", laterPushes, held, err)
			}
			// what the store in use lacks is told by its head: below what is held, or gone on from the export
			reason := fmt.Sprintf("ref %s: evs answers a head below the mirror's version %d", world.refId, version)
			if 0 < laterPushes {
				reason = fmt.Sprintf("ref %s: evs answers another history than the mirror's version %d", world.refId, version)
			}
			if coverage, err := mirror.Coverage(t.Context()); err != nil || coverage.Full || !slices.Contains(coverage.Reasons, reason) {
				t.Errorf("the coverage %d pushes past the import: %+v %v, want %q", laterPushes, coverage, err, reason)
			}
		}
		if alarms := evsImportedTestAlarms(device); (alarms == 0) != signed {
			t.Errorf("%d alarms, the import signed %t", alarms, signed)
		}
	}
}

// A mirror of check's repo on device, and a sync of it that must succeed.
func (self *evsImportedTestCase) mirror(t *testing.T, device *evsTestClient) (*EvsMirror, func() *EvsMirrorSyncResult) {
	t.Helper()
	mirror, err := NewEvsMirror(device.client, self.world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	return mirror, func() *EvsMirrorSyncResult {
		t.Helper()
		result, err := mirror.Sync(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
}

// Fails unless mirror holds the world's ref at version with chain.
func (self *evsImportedTestCase) mirrored(t *testing.T, mirror *EvsMirror, version uint64, chain [sha256.Size]byte) {
	t.Helper()
	if held, ok, err := mirror.Store().Ref(self.world.refId); err != nil || !ok || held.Version != version || held.Chain != chain {
		t.Fatalf("the mirror holds %+v, not version %d: %v", held, version, err)
	}
}

// A clock set back or forward between a sync and an import says nothing of which history a mirror holds: one the import
// took stays as it is and fails no sync, and one the store in use goes on from is mirrored on.
func TestEvsMirrorTellsAnImportsHistoryWhateverTheClockSaid(t *testing.T) {
	check := newEvsImportedTestCase(t)
	device := check.device(t, newEvsTestStore(t))
	mirror, sync := check.mirror(t, device)
	version, chain := check.world.head()
	goOn := func() {
		t.Helper()
		if _, _, err := evsTestRead(t, device, check.world, "a.txt"); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			check.world.push(&evsTestChange{path: "a.txt", content: []byte("a in the new store")})
		}
	}
	device.clock.advance(time.Hour)
	sync()
	check.mirrored(t, mirror, version, chain)
	device.clock.advance(-time.Hour)
	check.bringBack(t, check.admin)
	goOn()
	if result := sync(); !slices.Equal(result.LowerRefIds, []Id{check.world.refId}) {
		t.Fatalf("a mirror of what the import took, stamped after it: %+v", result)
	}
	check.mirrored(t, mirror, version, chain)
	if alarms := evsImportedTestAlarms(device); alarms != 0 {
		t.Errorf("%d alarms", alarms)
	}
	if _, _, err := evsTestRead(t, device, check.world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	// the store in use then serves another history from below what the device read of it: no import's
	check.world.restore(check.export)
	check.world.pushLabel = " in another store"
	for range 6 {
		check.world.push(&evsTestChange{path: "a.txt", content: []byte("a in another store")})
	}
	if _, err := mirror.Sync(t.Context()); !errors.Is(err, ErrEvsChainBroken) {
		t.Fatalf("a sync from a store that forked: %v", err)
	}

	check = newEvsImportedTestCase(t)
	device = check.device(t, newEvsTestStore(t))
	check.bringBack(t, check.admin)
	device.clock.advance(time.Hour)
	goOn()
	device.clock.advance(-time.Hour)
	mirror, sync = check.mirror(t, device)
	sync()
	check.world.push(&evsTestChange{path: "b.txt", content: []byte("b in the new store")})
	if result := sync(); len(result.LowerRefIds) != 0 || result.VersionCount != 1 {
		t.Fatalf("a mirror of the store in use, stamped before the import: %+v", result)
	}
	version, chain = check.world.head()
	check.mirrored(t, mirror, version, chain)
}

// A sync that found a version's objects missing keeps the version's statement, and an import then takes the version: the
// one the store in use has there takes its place, and the mirror goes on.
func TestEvsMirrorTakesAnotherVersionWhereAnImportTookOneHeldInPart(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	check.export = world.snapshot()
	check.version, check.chain = world.head()
	device := check.device(t, newEvsTestStore(t))
	mirror, sync := check.mirror(t, device)
	sync()
	world.push(&evsTestChange{path: "c.txt", content: []byte("c after the export"), segment: true, introduced: true})
	world.missingObjects = true
	if result := sync(); result.MissingCount == 0 {
		t.Fatalf("a version whose segment is not served: %+v", result)
	}
	check.mirrored(t, mirror, check.version, check.chain)
	world.missingObjects = false
	if _, _, err := evsTestRead(t, device, world, "c.txt"); err != nil {
		t.Fatal(err)
	}
	check.bringBack(t, check.admin)
	world.pushLabel = " in the new store"
	world.push(&evsTestChange{path: "a.txt", content: []byte("a in the new store")})
	if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	if result := sync(); len(result.LowerRefIds) != 0 || result.MissingCount != 0 {
		t.Fatalf("a sync past the import: %+v", result)
	}
	version, chain := world.head()
	check.mirrored(t, mirror, version, chain)
	if held, err := mirror.Check(t.Context()); err != nil || len(held.Failures) != 0 {
		t.Errorf("what the mirror holds: %+v %v", held, err)
	}
}

// A mirror raises a ref to the last version it holds whole and pins no head past it, so an import may take versions it
// holds and lower no pin: the import's head is no fork all the same, whether the mirror's sync or a read met the import
// first, and on a device that never read the repo.
func TestEvsMirrorAlarmsNoImportOfWhatItHeldPastItsPin(t *testing.T) {
	for _, met := range []string{"by a sync", "by a read", "by a device that never read"} {
		check := newEvsImportedTestCase(t)
		world := check.world
		check.export = world.snapshot()
		check.version, check.chain = world.head()
		var device *evsTestClient
		if met == "by a device that never read" {
			device = evsTestReaderThrough(t, world, check.site, newEvsTestStore(t), world.gkm, evsTestId("device"))
		} else {
			device = check.device(t, newEvsTestStore(t))
		}
		mirror, sync := check.mirror(t, device)
		world.push(&evsTestChange{path: "a.txt", content: []byte("a past the export")})
		version, chain := world.head()
		world.push(&evsTestChange{path: "c.txt", content: []byte("c past the export"), segment: true, introduced: true})
		world.missingObjects = true
		if result := sync(); result.MissingCount == 0 {
			t.Fatalf("a version whose segment is not served, met %s: %+v", met, result)
		}
		check.mirrored(t, mirror, version, chain)
		if pin, ok, err := device.client.pins.Pin(world.repoId, world.refId); err != nil || (ok && pin.Version != check.version) {
			t.Fatalf("the pin of a head held in part, met %s: %+v %v", met, pin, err)
		}
		world.missingObjects = false
		check.bringBack(t, check.admin)
		if met == "by a read" {
			if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			if result := sync(); !slices.Equal(result.LowerRefIds, []Id{world.refId}) {
				t.Errorf("a sync past the import, met %s: %+v", met, result)
			}
			check.mirrored(t, mirror, version, chain)
		}
		if alarms := evsImportedTestAlarms(device); alarms != 0 {
			t.Errorf("%d alarms of an import met %s", alarms, met)
		}
	}
}

// The ERASEs of the store an import left in use reach a mirror that holds the erasure ref past the export: each removes
// the slot copies it names, once, while the mirror keeps the ERASEs it held.
func TestEvsMirrorAppliesTheErasuresOfTheStoreAnImportLeftInUse(t *testing.T) {
	check := newEvsImportedTestCase(t)
	erasures := check.world.erasureRef(check.admin)
	key := func(name string) *EvsErasedKey { return &EvsErasedKey{SlotId: evsTestId(name)} }
	export := erasures.snapshot()
	erasures.erase(key("erased before 1"))
	erasures.erase(key("erased before 2"))
	device := check.device(t, newEvsTestStore(t))
	mirror, sync := check.mirror(t, device)
	sync()
	holds := func(name string) bool {
		t.Helper()
		held, err := mirror.Store().Has(EvsMirrorSlotKey(evsTestId(name).Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		return held
	}
	for _, name := range []string{"erased since 1", "erased since 2", "kept"} {
		if err := mirror.Store().Put(EvsMirrorSlotKey(evsTestId(name).Bytes()), strings.NewReader("a slot's bytes")); err != nil {
			t.Fatal(err)
		}
	}
	device.clock.advance(time.Minute)
	check.bringBack(t, check.admin)
	erasures.restore(export)
	erasures.pushLabel = " in the new store"

	erasures.erase(key("erased since 1"))
	result := sync()
	if !slices.Contains(result.LowerRefIds, erasures.refId) || result.ErasureCount != 1 || result.RemovedSlotCount != 1 || holds("erased since 1") {
		t.Fatalf("an ERASE below the ones the mirror holds: %+v", result)
	}
	erasures.erase(key("erased since 2"))
	erasures.erase(key("in no copy"))
	result = sync()
	if !slices.Contains(result.LowerRefIds, erasures.refId) || result.ErasureCount != 2 || result.RemovedSlotCount != 1 || holds("erased since 2") {
		t.Fatalf("ERASEs past the ones the mirror holds: %+v", result)
	}
	if result := sync(); result.ErasureCount != 0 || !holds("kept") {
		t.Fatalf("a sync with no ERASE since: %+v", result)
	}
	if held, ok, err := mirror.Store().Ref(erasures.refId); err != nil || !ok || held.Version != 2 {
		t.Errorf("what the mirror holds of the erasure ref: %+v %v", held, err)
	}
	if alarms := evsImportedTestAlarms(device); alarms != 0 {
		t.Errorf("%d alarms", alarms)
	}
}

// Puts a slot copy under each name into mirror, and answers whether mirror holds one under a name.
func evsMirrorTestSlots(t *testing.T, mirror *EvsMirror, names ...string) func(name string) bool {
	t.Helper()
	for _, name := range names {
		if err := mirror.Store().Put(EvsMirrorSlotKey(evsTestId(name).Bytes()), strings.NewReader("a slot's bytes")); err != nil {
			t.Fatal(err)
		}
	}
	return func(name string) bool {
		t.Helper()
		held, err := mirror.Store().Has(EvsMirrorSlotKey(evsTestId(name).Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		return held
	}
}

// An ERASE whose record the store did not serve at first is applied by the sync that finds it, though a later ERASE was
// applied before.
func TestEvsMirrorAppliesAnErasureFoundAfterALaterOne(t *testing.T) {
	check := newEvsImportedTestCase(t)
	erasures := check.world.erasureRef(check.admin)
	device := check.device(t, newEvsTestStore(t))
	mirror, sync := check.mirror(t, device)
	sync()
	holds := evsMirrorTestSlots(t, mirror, "erased first", "erased next")
	first := erasures.erase(&EvsErasedKey{SlotId: evsTestId("erased first")})
	erasures.erase(&EvsErasedKey{SlotId: evsTestId("erased next")})
	erasures.missingRecords = map[uint64]bool{first: true}
	if result := sync(); result.MissingCount != 1 || !holds("erased first") || holds("erased next") {
		t.Fatalf("a sync that misses the first ERASE's record: %+v", result)
	}
	erasures.missingRecords = nil
	if result := sync(); result.MissingCount != 0 || holds("erased first") {
		t.Fatalf("a sync that finds the first ERASE's record: %+v, the copy it destroys held: %t", result, holds("erased first"))
	}
	if held, ok, err := mirror.Store().Ref(erasures.refId); err != nil || !ok || held.Version != 2 {
		t.Errorf("what the mirror holds of the erasure ref: %+v %v", held, err)
	}
	if result := sync(); result.ErasureCount != 0 {
		t.Errorf("a sync with no ERASE since: %+v", result)
	}
}

// An ERASE of the store an import left in use whose record is missing holds back no later one, and is applied once its
// record is found.
func TestEvsMirrorAppliesLaterErasuresOfTheStoreInUsePastOneMissing(t *testing.T) {
	check := newEvsImportedTestCase(t)
	erasures := check.world.erasureRef(check.admin)
	export := erasures.snapshot()
	erasures.erase(&EvsErasedKey{SlotId: evsTestId("erased before 1")})
	erasures.erase(&EvsErasedKey{SlotId: evsTestId("erased before 2")})
	erasures.erase(&EvsErasedKey{SlotId: evsTestId("erased before 3")})
	device := check.device(t, newEvsTestStore(t))
	mirror, sync := check.mirror(t, device)
	sync()
	holds := evsMirrorTestSlots(t, mirror, "erased since 1", "erased since 2")
	device.clock.advance(time.Minute)
	check.bringBack(t, check.admin)
	erasures.restore(export)
	erasures.pushLabel = " in the new store"

	first := erasures.erase(&EvsErasedKey{SlotId: evsTestId("erased since 1")})
	erasures.erase(&EvsErasedKey{SlotId: evsTestId("erased since 2")})
	erasures.missingRecords = map[uint64]bool{first: true}
	result := sync()
	if !slices.Contains(result.LowerRefIds, erasures.refId) || result.MissingCount != 1 || !holds("erased since 1") || holds("erased since 2") {
		t.Fatalf("a sync that misses the first ERASE's record: %+v, the copy the next destroys held: %t", result, holds("erased since 2"))
	}
	erasures.missingRecords = nil
	if result := sync(); result.MissingCount != 0 || holds("erased since 1") {
		t.Fatalf("a sync that finds the first ERASE's record: %+v", result)
	}
	if result := sync(); result.ErasureCount != 0 {
		t.Errorf("a sync with no ERASE since: %+v", result)
	}
}

// A sync that fails once it took an ERASE leaves the emptied slots to the next one, which reads again the copy the store
// still has a slot for and counts the slot that went as erased, not missing.
func TestEvsMirrorReadsErasedSlotsAgainAfterASyncThatFailed(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	erasures := world.erasureRef(check.admin)
	gone, stripped := evsTestId("a slot that goes"), evsTestId("a slot that is stripped")
	version := world.push(&evsTestChange{path: "keyed.txt", content: []byte("keyed in a slot"), segment: true, introduced: true, slotId: &gone})
	erasures.erase(&EvsErasedKey{SlotId: gone}, &EvsErasedKey{SlotId: stripped, KeyIndex: 1})
	delete(world.slots, string(gone.Bytes()))
	erasures.slots = map[string][]byte{string(stripped.Bytes()): []byte("the slot without the key")}
	device := check.device(t, newEvsTestStore(t))
	mirror, sync := check.mirror(t, device)
	holds := evsMirrorTestSlots(t, mirror, "a slot that is stripped")

	world.omitVersion = version
	if _, err := mirror.Sync(t.Context()); err == nil {
		t.Fatal("a sync with a version left out of the log succeeded")
	}
	if held, ok, err := mirror.Store().Ref(erasures.refId); err != nil || !ok || held.Version != 1 || holds("a slot that is stripped") {
		t.Fatalf("the sync that failed took no ERASE: %+v %v", held, err)
	}
	world.omitVersion = 0
	result := sync()
	if result.MissingCount != 0 || !holds("a slot that is stripped") || holds("a slot that goes") {
		t.Fatalf("the sync after it: %+v, the slot the store still has held: %t", result, holds("a slot that is stripped"))
	}
	version, chain := world.head()
	check.mirrored(t, mirror, version, chain)
}

// A head below what a mirror held when an import came is no fork, but one below what this device read of the store in use
// since is, and it is alarmed: the mirror passed it over as the import's.
func TestEvsMirrorAlarmsARollbackOfTheStoreAnImportLeftInUse(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	device := check.device(t, newEvsTestStore(t))
	mirror, sync := check.mirror(t, device)
	sync()
	version, chain := world.head()
	device.clock.advance(time.Minute)
	check.bringBack(t, check.admin)
	world.push(&evsTestChange{path: "a.txt", content: []byte("a in the new store")})
	if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	if result := sync(); !slices.Equal(result.LowerRefIds, []Id{world.refId}) || evsImportedTestAlarms(device) != 0 {
		t.Fatalf("a sync below what the import took: %+v, %d alarms", result, evsImportedTestAlarms(device))
	}
	world.restore(check.export)
	if result, err := mirror.Sync(t.Context()); !errors.Is(err, ErrEvsHeadForked) || evsImportedTestAlarms(device) == 0 {
		t.Errorf("a sync of a store that went back: %+v %v, %d alarms", result, err, evsImportedTestAlarms(device))
	}
	check.mirrored(t, mirror, version, chain)
}

// A clock set back or forward between a sync and an import changes nothing for a head below what the mirror holds either:
// one the import explains raises no alarm, and one that lies below what the mirror took of the store in use since does.
func TestEvsMirrorTellsALowerHeadsHistoryWhateverTheClockSaid(t *testing.T) {
	check := newEvsImportedTestCase(t)
	device := check.device(t, newEvsTestStore(t))
	mirror, sync := check.mirror(t, device)
	version, chain := check.world.head()
	device.clock.advance(time.Hour)
	sync()
	device.clock.advance(-time.Hour)
	check.bringBack(t, check.admin)
	if _, _, err := evsTestRead(t, device, check.world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if result := sync(); !slices.Equal(result.LowerRefIds, []Id{check.world.refId}) {
			t.Fatalf("a mirror of what the import took, stamped after it: %+v", result)
		}
	}
	check.mirrored(t, mirror, version, chain)
	if alarms := evsImportedTestAlarms(device); alarms != 0 {
		t.Errorf("%d alarms of a head that the import explains", alarms)
	}

	check = newEvsImportedTestCase(t)
	device = check.device(t, newEvsTestStore(t))
	check.bringBack(t, check.admin)
	device.clock.advance(time.Hour)
	if _, _, err := evsTestRead(t, device, check.world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	device.clock.advance(-time.Hour)
	check.world.push(&evsTestChange{path: "a.txt", content: []byte("a in the new store")})
	version, chain = check.world.head()
	// held in part, so that the sync leaves this device's pin at the export's version
	check.world.push(&evsTestChange{path: "c.txt", content: []byte("c in the new store"), segment: true, introduced: true})
	check.world.missingObjects = true
	mirror, sync = check.mirror(t, device)
	sync()
	check.mirrored(t, mirror, version, chain)
	check.world.missingObjects = false
	check.world.restore(check.export)
	if _, err := mirror.Sync(t.Context()); err != nil || evsImportedTestAlarms(device) == 0 {
		t.Errorf("a store in use that went back, mirrored at a time before the import: %d alarms, %v", evsImportedTestAlarms(device), err)
	}
	check.mirrored(t, mirror, version, chain)
}
