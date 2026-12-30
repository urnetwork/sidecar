//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A run of the clash test's repos between two logs, at its inventory.
func storageBringTestRun(test *storageClashTest, access *StorageMigrationMergeAccess) *storageMigrationRun {
	test.t.Helper()
	pixel := test.pixel
	return &storageMigrationRun{engine: test.engine(), source: test.sourceClient, destination: test.destinationClient, mergeAccess: access,
		migration: &SidecarMigration{
			MigrationId: test.migrationId, Reason: SidecarMigrationDesignated, State: SidecarMigrationRunning, Repos: test.repos,
			Source:      StorageStoreRef{Mode: StorageModeIsland, HolderId: &pixel, GenesisSha256: bytes.Repeat([]byte{1}, sha256.Size)},
			Destination: &StorageStoreRef{Mode: StorageModeNetwork, HolderId: &pixel, GenesisSha256: bytes.Repeat([]byte{2}, sha256.Size)},
		}}
}

// A merge leaves out only what nobody can miss: a repo it can't bring stays in its record with the reason, and one whose
// creation this device can finish comes along.
func TestStorageBringSaysWhatTheSourceDoesNotList(t *testing.T) {
	keying, deleted, moved := protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED
	for _, row := range []struct {
		name       string
		unlisted   protocol.EvsRefusalCode
		unfinished protocol.EvsRefusalCode
		freed      bool
		step       SidecarMigrationStep
		stayed     string
	}{
		{name: "never got its first key", unlisted: keying, unfinished: protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY},
		{name: "its keys are there", unlisted: keying, step: SidecarMigrationStepInventoried},
		{name: "another device's to finish", unlisted: keying, unfinished: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID, step: SidecarMigrationStepSkipped, stayed: StorageStaysUnfinished},
		{name: "still arriving", unlisted: keying, unfinished: keying, step: SidecarMigrationStepSkipped, stayed: StorageStaysUnfinished},
		{name: "deleted", unlisted: deleted, unfinished: deleted},
		{name: "an earlier merge brought it", unlisted: moved, unfinished: moved, freed: true},
	} {
		test := newStorageClashTest(t)
		notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
		other := test.sourceRepo("other", protocol.RepoKind_REPO_KIND_GENERAL, "other", 20)
		test.source.unlisted = map[string]protocol.EvsRefusalCode{evsUrlId(notes.RepoId): row.unlisted}
		test.source.unfinished = map[string]protocol.EvsRefusalCode{evsUrlId(notes.RepoId): row.unfinished}
		run := storageBringTestRun(test, &StorageMigrationMergeAccess{})
		if row.freed {
			if err := run.engine.save(&SidecarMigration{
				MigrationId: NewId(), Reason: SidecarMigrationDesignated, State: SidecarMigrationDone, Source: run.migration.Source.clone(),
				Destinations: []StorageStoreRef{run.migration.Destination.clone()},
				Repos:        []*SidecarMigrationRepo{{RepoId: notes.RepoId, Step: SidecarMigrationStepFreed}},
			}); err != nil {
				t.Fatal(err)
			}
		}
		if err := run.inventory(t.Context()); err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		if other := run.migration.repo(other.RepoId); other == nil || other.Step != SidecarMigrationStepInventoried || other.ByteCount != 20 {
			t.Errorf("%s: the other repo is held up: %+v", row.name, other)
		}
		counted := run.migration.repo(notes.RepoId)
		if row.step == "" {
			if counted != nil {
				t.Errorf("%s: %+v", row.name, counted)
			}
			continue
		}
		if counted == nil || counted.Step != row.step || counted.Stayed != row.stayed || storageBringStayed(counted) != (row.step != SidecarMigrationStepFreed) {
			t.Errorf("%s: %+v", row.name, counted)
			continue
		}
		run.migration.State = SidecarMigrationDone
		if row.stayed != "" {
			counted, stays := (&storageBringRecord{}).clone(), []*StorageStayed{}
			for _, stayed := range counted.stayed(run.migration) {
				if stayed.Name == notes.Name {
					stays = append(stays, stayed)
				}
			}
			if len(stays) != 1 || stays[0].Reason != row.stayed || *stays[0].RepoId != notes.RepoId {
				t.Errorf("%s: the page says %+v", row.name, stays)
			}
		}
	}

	// a repo that the source lost is no repo without a key: nothing says that all came
	test := newStorageClashTest(t)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	test.source.unlisted = map[string]protocol.EvsRefusalCode{evsUrlId(notes.RepoId): moved}
	if err := storageBringTestRun(test, &StorageMigrationMergeAccess{}).inventory(t.Context()); !IsEvsRefusal(err, moved) {
		t.Errorf("a repo that no merge brought and that is gone: %v", err)
	}
}

// What was made between the merge's proposal and its device's move comes along, but for a vault that holds nothing; and who
// may move a repo is read again.
func TestStorageBringListsTheSourceAgain(t *testing.T) {
	test := newStorageClashTest(t)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	notes.Admin = false
	general := protocol.RepoKind_REPO_KIND_GENERAL
	later := &SidecarMigrationRepo{RepoId: evsTestId("made later"), Kind: general, Admin: true}
	vault := &SidecarMigrationRepo{RepoId: evsTestId("the vault"), Vault: true, Admin: true}
	test.source.sizes[evsUrlId(later.RepoId)] = 30
	run := storageBringTestRun(test, &StorageMigrationMergeAccess{SourceRepos: func(context.Context) ([]*SidecarMigrationRepo, error) {
		return []*SidecarMigrationRepo{{RepoId: notes.RepoId, Admin: true}, later, vault}, nil
	}})
	if err := run.inventory(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(run.migration.Repos) != 2 || run.migration.repo(later.RepoId) == nil || !run.migration.repo(notes.RepoId).Admin || run.migration.ByteCount != 40 {
		t.Fatalf("the merge counts %+v", run.migration.Repos)
	}
	test.source.sizes[evsUrlId(vault.RepoId)] = 5
	run.migration.repo(later.RepoId).Step = SidecarMigrationStepNone
	if err := run.inventory(t.Context()); err != nil || run.migration.repo(vault.RepoId) == nil || run.migration.ByteCount != 45 {
		t.Fatalf("a vault that holds something: %+v, %v", run.migration.Repos, err)
	}
}

// Nothing goes into a repo that somebody reads who couldn't read it before, until the person says yes to them: the source
// isn't cut, and one that is cut already is given back.
func TestStorageBringAsksBeforeItMergesIntoARepo(t *testing.T) {
	stranger := NewId()
	for _, cut := range []bool{false, true} {
		test := newStorageClashTest(t)
		mailcfg := test.sourceRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "", 10)
		held := test.heldRepo("mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG, "")
		clashId := NewId()
		asked := []Id{}
		run := storageBringTestRun(test, nil)
		run.mergeAccess = &StorageMigrationMergeAccess{
			Repos: func(context.Context) ([]*SidecarMigrationRepo, error) { return test.held, nil },
			CheckReaders: func(_ context.Context, migrationId Id, repoId Id, targetId Id) error {
				if migrationId != run.migration.MigrationId || repoId != mailcfg.RepoId {
					t.Errorf("asked about %s", repoId)
				}
				asked = append(asked, targetId)
				if slices.Contains(run.migration.repo(repoId).ReaderIds, stranger) {
					return nil
				}
				return &storageBringReadersError{ids: []Id{stranger}, names: []string{"Ann"}}
			},
		}
		mailcfg.Step, mailcfg.ClashId = SidecarMigrationStepInventoried, &clashId
		if cut {
			// a merge gives its source back by the cut that it recorded with the step
			cutId := NewId()
			mailcfg.Step, mailcfg.SourceCutId = SidecarMigrationStepCut, &cutId
			test.source.cuts[evsUrlId(mailcfg.RepoId)] = cutId
		}
		run.migration.Clashes = []*SidecarMigrationClash{{
			ClashId: &clashId, RepoId: mailcfg.RepoId, WithRepoId: &held.RepoId, Kind: mailcfg.Kind, Choice: SidecarMigrationMerge,
			Choices: []SidecarMigrationResolution{SidecarMigrationMerge, SidecarMigrationSkip},
		}}
		var raised *storageMigrateClashError
		if err := run.moveRepo(t.Context(), mailcfg); !errors.As(err, &raised) || raised.reason != SidecarMigrationClashReaders || !errors.Is(err, errStorageBringReaders) {
			t.Fatalf("cut %v: %v", cut, err)
		}
		if !slices.Equal(asked, []Id{held.RepoId}) || mailcfg.Step != SidecarMigrationStepInventoried {
			t.Errorf("cut %v: asked about %v at %s", cut, asked, mailcfg.Step)
		}
		test.source.stateLock.Lock()
		state, moved := test.source.states[evsUrlId(mailcfg.RepoId)]
		test.source.stateLock.Unlock()
		if moved != cut || cut && state != protocol.EvsRepoState_EVS_REPO_ACTIVE || len(test.destination.callsOf(held.RepoId)) != 0 {
			t.Errorf("cut %v: the source is %s and the destination was called: %v", cut, state, test.destination.callsOf(held.RepoId))
		}
		mailcfg.ReaderIds = []Id{stranger}
		if err := run.checkMergeReaders(t.Context(), mailcfg, storageMigrateRouteMerge); err != nil {
			t.Errorf("cut %v: after the yes: %v", cut, err)
		}
	}
}

// A mail address list of the network's is read by every member's device: whoever couldn't read the one that goes into it is
// named, and nobody whom the source let read it already, nor the person's own other device.
func TestStorageBringReadersOfTheRepoItGoesInto(t *testing.T) {
	source, destination := newTestStorageMergeNets(t)
	thisId, at := source.owner.sidecarId, time.UnixMilli(destination.timeMs+60*1000)
	mailcfg := func(net *testConfigNet, label string) Id {
		repoId := testConfigId(label)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILCFG})
		return repoId
	}
	fromId, intoId := mailcfg(source, "the phone's addresses"), mailcfg(destination, "the network's addresses")
	_, known := source.consentedMember("known in both")
	destination.consentedMember("known in both")
	_, stranger := destination.consentedMember("a stranger")
	reads := func(net *testConfigNet, repoId Id, sidecarId Id) bool {
		acl, err := net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		return acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, at).Rights.Has(AclEvsRead)
	}
	if !reads(source, fromId, known.sidecarId) || !reads(destination, intoId, stranger.sidecarId) {
		t.Fatal("a member's device doesn't read the network's address list")
	}
	readerIds, err := storageBringReadersInto(source.log.State(), destination.log.State(), thisId, fromId, intoId, at)
	if err != nil || !slices.Equal(readerIds, []Id{stranger.sidecarId}) {
		t.Fatalf("the readers named: %v, %v; the stranger is %s", readerIds, err, stranger.sidecarId)
	}
	if _, err := storageBringReadersInto(source.log.State(), destination.log.State(), thisId, fromId, testConfigId("no repo"), at); !errors.Is(err, errStorageMergeRepoDiffers) {
		t.Errorf("a repo that the destination doesn't name: %v", err)
	}
}

// The network's store makes its own list of listeners after the joining device listed what it brings, as a computer that has
// just begun to hold the network's storage does. Its log names one at most, so the device's own is asked about as the
// detection would have asked, which a join answers by itself, and isn't tried again without end.
func TestStorageBringMeetsTheListenersRepoMadeMeanwhile(t *testing.T) {
	source, destination := newTestStorageMergeNets(t)
	test := newStorageClashTest(t)
	listeners := test.sourceRepo("listeners", protocol.RepoKind_REPO_KIND_LISTENERS, "", 10)
	made := test.heldRepo("listeners", protocol.RepoKind_REPO_KIND_LISTENERS, "")
	create := func(net *testConfigNet, repoId Id) {
		net.nextBaseFeatures(AuthFeatureListeners)
		if verdict := net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
			t.Fatalf("the base that turns lists of listeners on: %v", verdict.Refusal)
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_LISTENERS,
		})
	}
	create(source, listeners.RepoId)
	held := []*SidecarMigrationRepo{}
	run := storageBringTestRun(test, nil)
	// a list of listeners is known as one by the verified log of the very store that the migration names
	for client, net := range map[*EvsClient]*testConfigNet{test.sourceClient: source, test.destinationClient: destination} {
		client.args.NetworkId = net.networkId
		client.args.Config = func() GkmAuthView { return net.log.State() }
	}
	run.migration.Source.GenesisSha256 = bytes.Clone(source.log.State().genesisChain[:])
	run.migration.Destination.GenesisSha256 = bytes.Clone(destination.log.State().genesisChain[:])
	run.keys = &StorageMigrateKeys{}
	run.mergeAccess = &StorageMigrationMergeAccess{
		Repos: func(context.Context) ([]*SidecarMigrationRepo, error) { return held, nil },
		CreateRepo: func(_ context.Context, migrationId Id, repoId Id) error {
			_, err := storageBringReaders(source.log.State(), destination.log.State(), source.owner.sidecarId, repoId, time.UnixMilli(destination.timeMs))
			return err
		},
	}
	if err := run.detect(t.Context()); err != nil || len(run.migration.Clashes) != 0 {
		t.Fatalf("the detection: %+v, %v", run.migration.Clashes, err)
	}

	create(destination, made.RepoId)
	held = test.held
	var asked *storageMigrateReopenError
	if err := run.place(t.Context(), listeners); !errors.As(err, &asked) || !errors.Is(err, errStorageMergeRepoDiffers) {
		t.Fatalf("a second listeners repo: %v", err)
	}
	clash := storageClashTestClashOf(t, run.migration, listeners)
	if clash.Reason != SidecarMigrationClashSingleton || *clash.WithRepoId != made.RepoId || !clash.Open() {
		t.Errorf("the clash: %+v", clash)
	}
}

// What stayed keeps the page's row after its end was read, and comes when the person asks for it after all: who could read
// it is asked anew, and a device that uses its own storage again shows no row.
func TestStorageBringWhatStayed(t *testing.T) {
	world := newStorageClashTest(t)
	island := newStorageJoinTestNet(t, "joined network", "phone")
	device := newStorageJoinTestDevice(t, island.networkId, island.owner)
	engine := world.engine()
	// the enrollment's own, or the device makes itself another
	engine.enrollment = device.sidecar.migrationEnrollment()
	device.sidecar.migrationEngine.value = engine
	thisId, holderId := island.owner.sidecarId, NewId()
	networkSha256 := bytes.Repeat([]byte{2}, sha256.Size)
	network := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: networkSha256}
	own := StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Repeat([]byte{1}, sha256.Size)}
	use := func(ref StorageStoreRef) {
		tracker := device.sidecar.storeTracker()
		tracker.stateLock.Lock()
		tracker.initialized, tracker.inUse = true, ref
		tracker.stateLock.Unlock()
	}
	use(network)
	notesId, filmsId, clashId := NewId(), NewId(), NewId()
	merge := &SidecarMigration{
		MigrationId: NewId(), Reason: SidecarMigrationDesignated, State: SidecarMigrationDone, Source: own, Destinations: []StorageStoreRef{network},
		Destination: &network, Detected: true, NamesCarried: true,
		Repos: []*SidecarMigrationRepo{
			{RepoId: notesId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "notes", Step: SidecarMigrationStepSkipped, ClashId: &clashId, ReaderIds: []Id{holderId}, Error: "asked"},
			{RepoId: filmsId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "films", Step: SidecarMigrationStepFreed},
		},
		Clashes: []*SidecarMigrationClash{{ClashId: &clashId, RepoId: notesId, Choice: SidecarMigrationSkip}},
	}
	if err := engine.save(merge); err != nil {
		t.Fatal(err)
	}
	key := merge.MigrationId.String()
	if err := device.sidecar.updateStorageBringRecord(func(record *storageBringRecord) {
		record.Yes, record.DoneMs[key] = networkSha256, 7
		record.Stays[notesId.String()] = StorageStaysReaders
		record.Readers[notesId.String()] = &storageBringReaderAnswer{ReaderIds: []Id{holderId}}
		record.Settings[key], record.Settings["another merge"] = []string{"a rule"}, []string{"not this one's"}
	}); err != nil {
		t.Fatal(err)
	}
	page := func() *StorageJoinPage {
		t.Helper()
		page, err := device.sidecar.StorageJoinPage(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	act := func(act *StorageJoinAct) error {
		return device.sidecar.ActOnStorageJoin(t.Context(), act, SidecarActConfirmed)
	}
	for _, seen := range []bool{false, true} {
		if seen {
			if err := act(&StorageJoinAct{Act: StorageJoinActSeen}); err != nil {
				t.Fatal(err)
			}
		}
		shown := page()
		if shown.Stage != StorageJoinPageDone || !shown.SomeStays || len(shown.Stays) != 2 || shown.Stays[0].Reason != StorageStaysReaders ||
			*shown.Stays[0].RepoId != notesId || shown.Stays[1].RepoId != nil || shown.Stays[1].Name != "a rule" {
			t.Fatalf("read %v: %+v", seen, shown)
		}
	}
	use(own)
	if stage := page().Stage; stage == StorageJoinPageDone {
		t.Error("a device with its own storage in use says that the rest is in the network's")
	}
	use(network)

	if err := act(&StorageJoinAct{Act: StorageJoinActBring, RepoId: &filmsId}); !errors.Is(err, ErrStorageJoinUnknown) {
		t.Errorf("a repo that came is brought again: %v", err)
	}
	if err := device.sidecar.ActOnStorageJoin(t.Context(), &StorageJoinAct{Act: StorageJoinActBring}, SidecarActUnconfirmed); !errors.Is(err, ErrStorageRefused) {
		t.Errorf("brought with no person's word: %v", err)
	}
	if err := act(&StorageJoinAct{Act: StorageJoinActBring, RepoId: &notesId}); err != nil {
		t.Fatal(err)
	}
	again, err := engine.Get(merge.MigrationId)
	if err != nil {
		t.Fatal(err)
	}
	notes := again.repo(notesId)
	if again.State != SidecarMigrationPaused || again.Detected || again.NamesCarried || len(again.Clashes) != 0 ||
		notes.Step != SidecarMigrationStepNone || notes.ClashId != nil || len(notes.ReaderIds) != 0 || notes.Error != "" || again.repo(filmsId).Step != SidecarMigrationStepFreed {
		t.Fatalf("the merge goes on as %+v with %+v", again, notes)
	}
	record, err := device.sidecar.storageBringRecord()
	if err != nil || record.Readers[notesId.String()] != nil || record.Stays[notesId.String()] != "" || record.DoneMs[key] != 0 || len(record.Seen) != 0 {
		t.Fatalf("what was said about it: %+v, %v", record, err)
	}
	if stage := page().Stage; stage != StorageJoinPageBringing {
		t.Errorf("the page says %q", stage)
	}
	if _, err := engine.BringSkipped(t.Context(), merge.MigrationId, []Id{notesId}, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationState) {
		t.Errorf("a merge under way took it again: %v", err)
	}
}
