//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// A folder that was deleted while the network's whole storage moves home or to another device: the move leaves it where
// it is until its restore window ends (DESIGN 11.12, 11.13.1), asks nobody about it and waits for nothing of it.
// Synthetic values only.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Files the owner's deletion of the repo, and answers its id.
func testDeleteRepo(net *testConfigNet, repoId Id, label string, now bool) Id {
	net.t.Helper()
	deletionId := testConfigId(label)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: net.header(), RepoId: repoId.Bytes(), DeletionId: deletionId.Bytes(), Now: now,
	})
	return deletionId
}

// Neither way does a move ask what to do with a deleted folder, which nobody could answer but by leaving it out. One that
// is deleted after it was listed, or fetched, leaves the move before the source's log stops for good, with what was
// fetched of it, and one that is restored until then moves as any other.
func TestAWholeMoveLeavesADeletedFolderWhereItIs(t *testing.T) {
	for name, fromServers := range map[string]bool{"home from our servers": true, "to another device": false} {
		t.Run(name, func(t *testing.T) {
			across, stores := newStorageAcrossTestNet(t), newStorageClashTest(t)
			net := across.net
			photosId, notesId := net.createGeneralRepo("photos"), net.createGeneralRepo("notes")
			list := func(ctx context.Context) ([]*SidecarMigrationRepo, error) {
				repos, err := storageMigrationWholeReposFrom(net.log.State(), net.owner.sidecarId, time.UnixMilli(net.timeMs))
				for _, repo := range repos {
					if repo.RepoId != photosId && repo.RepoId != notesId {
						// the network's own ones aren't what this test is about
						repo.Admin = true
					}
				}
				return repos, err
			}
			destination := across.store(across.next)
			migration := &SidecarMigration{
				MigrationId: NewId(), Whole: true, State: SidecarMigrationRunning, Reason: SidecarMigrationStoreMoved,
				Source: across.store(across.holder), Destination: &destination,
			}
			if fromServers {
				migration.Reason = SidecarMigrationDowngrade
				migration.Source = StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: storageJoinTestGenesis(net)}
			}
			migration.beginHome()
			run := &storageMigrationRun{
				engine: stores.engine(), migration: migration, source: stores.sourceClient, whole: &StorageMigrationWholeAccess{Repos: list},
			}
			// the next run's listing, and whether the log may stop on it
			lists := func(when string, wantPhotos bool) {
				t.Helper()
				if err := run.takeWholeRepos(t.Context()); err != nil {
					reasons := []string{}
					for _, clash := range migration.Clashes {
						reasons = append(reasons, clash.Reason)
					}
					t.Fatalf("%s the move stops: %v, %v", when, err, reasons)
				}
				if holdsPhotos, holdsNotes := migration.repo(photosId) != nil, migration.repo(notesId) != nil; holdsPhotos != wantPhotos || holdsNotes {
					t.Fatalf("%s the move brings the photos: %t, and the deleted notes: %t", when, holdsPhotos, holdsNotes)
				}
				if listed, err := list(t.Context()); err != nil || run.checkWholeRepos(listed) != nil {
					t.Fatalf("%s the log may not stop: %v, %v", when, err, run.checkWholeRepos(listed))
				}
			}
			changed := func(when string) {
				t.Helper()
				if listed, err := list(t.Context()); err != nil || !errors.Is(run.checkWholeRepos(listed), errStorageWholeReposChanged) {
					t.Fatalf("%s the log stops on the list from before: %v, %v", when, err, run.checkWholeRepos(listed))
				}
			}
			testDeleteRepo(net, notesId, "the notes' deletion", false)
			lists("with a folder that was deleted before,", true)

			migration.Home.repo(photosId).Fetched = true
			mirror, err := run.mirror(photosId)
			if err != nil {
				t.Fatal(err)
			}
			writer, err := mirror.Store().store.Create("fetched")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write([]byte("a part")); err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(writer.Commit(), writer.Close()); err != nil {
				t.Fatal(err)
			}
			deletionId := testDeleteRepo(net, photosId, "the photos' deletion", false)
			changed("with a folder that was deleted since it was fetched,")
			lists("once a fetched folder was deleted,", false)
			if left, err := mirror.Store().store.List(""); err != nil || len(left) != 0 || migration.Home.repo(photosId).Fetched {
				t.Fatalf("what was fetched of a deleted folder stays: %+v, %v", left, err)
			}

			net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{
				Header: net.header(), RepoId: photosId.Bytes(), DeletionId: deletionId.Bytes(),
			})
			changed("with a folder that was restored in time,")
			lists("once it was restored,", true)
		})
	}
}

// The first copy may take hours. Where the source says meanwhile that a folder was deleted, the move goes back to its
// list, which has the folder no more: it doesn't fail, and nobody has to start it again.
func TestAFolderDeletedWhileItIsFetchedSendsTheMoveBackToItsList(t *testing.T) {
	for _, code := range []protocol.EvsRefusalCode{protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING} {
		holder, genesis := testConfigId("desk"), evsTestBytes("network Genesis", 32)
		photos := &SidecarMigrationRepo{
			RepoId: testConfigId("photos"), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Admin: true, Step: SidecarMigrationStepInventoried,
		}
		migration := &SidecarMigration{
			MigrationId: NewId(), Whole: true, State: SidecarMigrationRunning, Reason: SidecarMigrationStoreMoved,
			Source:      StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: genesis},
			Destination: &StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder, GenesisSha256: genesis},
			Repos:       []*SidecarMigrationRepo{photos},
		}
		migration.beginHome()
		refuses := evsRefusingHandler(t, http.StatusConflict, &protocol.EvsRefusalReply{Code: code}, nil)
		run := &storageMigrationRun{
			engine: newStorageClashTest(t).engine(), migration: migration, source: newEvsTestClient(t, refuses, newEvsTestStore(t)).client,
			whole: &StorageMigrationWholeAccess{Repos: func(context.Context) ([]*SidecarMigrationRepo, error) {
				return []*SidecarMigrationRepo{photos.clone()}, nil
			}},
		}
		err := run.drive(t.Context())
		if !errors.Is(err, errStorageHomeAgain) || migration.State != SidecarMigrationRunning || migration.Home.Stage != StorageHomeStageFetch || migration.Home.Committed {
			t.Errorf("%s: the move is %s, and its run ends with %v", code, migration.State, err)
		}
	}
}

// Before the yes the person's page has what they can restore only until the move: neither a folder that was restored
// already nor one that nobody can restore any more, by its deletion or since its time is over.
func TestALookBeforeAMoveNamesWhatCanStillBeRestored(t *testing.T) {
	var notesId Id
	log := newStoreDesignationLogTestAfter(t, func(net *testConfigNet) {
		notesId = net.createGeneralRepo("notes")
		net.createGeneralRepo("photos")
		draftsId, listsId := net.createGeneralRepo("drafts"), net.createGeneralRepo("lists")
		testDeleteRepo(net, notesId, "the notes' deletion", false)
		testDeleteRepo(net, draftsId, "the drafts' shred", true)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{
			Header: net.header(), RepoId: listsId.Bytes(), DeletionId: testDeleteRepo(net, listsId, "the lists' deletion", false).Bytes(),
		})
	})
	log.bringsFiles(t)
	clock := &identityTestClock{current: time.UnixMilli(log.net.timeMs)}
	log.sidecar.clock = clock
	log.sidecar.leg = &sidecarConnectLeg{sidecar: log.sidecar, components: []SidecarComponent{newTestStorageComponent(t, log.sidecar, false)}}
	refuses := evsRefusingHandler(t, http.StatusNotFound, &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}, nil)
	client := newEvsTestClient(t, refuses, newEvsTestStore(t)).client
	log.sidecar.StorageMigrations().args.Client = func(context.Context, StorageStoreRef) (*EvsClient, error) { return client, nil }
	tracker := log.sidecar.storeTracker()
	func() {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		tracker.inUse, tracker.initialized = storageHomeRef(log.net.log.State(), log.holder.sidecarId), true
	}()
	shown := func() []Id {
		t.Helper()
		look, err := (&daemonStorageJobs{}).lookHome(t.Context(), log.sidecar, StorageHomeToDevice)
		if err != nil || look.Refusal != nil || look.Blocked != "" || len(look.Places) == 0 {
			t.Fatalf("the look before the move: %+v, %v", look, err)
		}
		return look.DeletedRepoIds
	}
	if repoIds := shown(); !slices.Equal(repoIds, []Id{notesId}) {
		t.Fatalf("what can be restored until the move: %v, not the notes %s alone", repoIds, notesId)
	}
	func() {
		clock.stateLock.Lock()
		defer clock.stateLock.Unlock()
		clock.current = clock.current.Add(DefaultAclAccessLogSettings().RepoRestoreWindow + time.Hour)
	}()
	if repoIds := shown(); len(repoIds) != 0 {
		t.Fatalf("once its time is over: %v", repoIds)
	}
}

// A restore is asked of the storage in use before the log keeps it: where the storage moved since the deletion there is
// nothing to restore, and a log that says otherwise would have every later move and every page look for the folder. With
// no word from the storage nothing is filed either.
func TestARestoreFilesNothingWhereTheStorageHasNothingOfTheFolder(t *testing.T) {
	deleted := &protocol.AclRepo{Deletion: &protocol.AclRepoDeletionRow{DeletionId: evsTestId("deletion").Bytes(), DeletedAt: 3}}
	for name, one := range map[string]struct {
		status int
		code   protocol.EvsRefusalCode
		moved  bool
	}{
		"moved on":          {status: http.StatusNotFound, code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND, moved: true},
		"another's to give": {status: http.StatusForbidden, code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE},
	} {
		test := newEvsTestClient(t, evsRefusingHandler(t, one.status, &protocol.EvsRefusalReply{Code: one.code}, nil), newEvsTestStore(t))
		view := &evsTestRepoView{row: deleted}
		test.client.args.Config = func() GkmAuthView { return view }
		err := test.client.Repo(evsTestId("repo")).Restore(t.Context())
		if err == nil || errors.Is(err, ErrEvsRestoreMoved) != one.moved || !one.moved && !IsEvsRefusal(err, one.code) || len(test.poster.filed) != 0 {
			t.Errorf("%s: %v, filed %v", name, err, test.poster.filed)
		}
	}
}

// In the middle of a move to our servers the folder can be on a device that gives this one no answer for as long as the
// deletion can be undone: an island, which no other device can ask, or a computer that is off. The log is with our servers by
// then, and that device's store restores the folder as it reads there that it should. So the person's restore is in the log
// all the same, once. A storage that is away with its log has nothing filed.
func TestARestoreIsFiledWhereTheFolderIsStillToComeToOurServers(t *testing.T) {
	for name, one := range map[string]struct {
		away  *EvsHolderOfflineError
		filed []bridge.SignedType
	}{
		"on an island":                {away: &EvsHolderOfflineError{Err: errStorageStillMoving, Moving: true}, filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_RESTORE}},
		"on a computer that is off":   {away: &EvsHolderOfflineError{Err: ErrStorageHolderOffline, Left: true}, filed: []bridge.SignedType{bridge.SignedType_SIGNED_REPO_RESTORE}},
		"with a storage that is away": {away: &EvsHolderOfflineError{Err: ErrStorageHolderOffline}},
	} {
		test := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t))
		test.client.http.transport = evsTestRoundTripFunc(func(*http.Request) (*http.Response, error) { return nil, one.away })
		deletion := &protocol.AclRepoDeletionRow{DeletionId: evsTestId("deletion").Bytes(), DeletedAt: 3}
		view := &evsTestRepoView{row: &protocol.AclRepo{Deletion: deletion}}
		test.client.args.Config = func() GkmAuthView { return view }
		repo := test.client.Repo(evsTestId("repo"))
		if err := repo.Restore(t.Context()); !errors.Is(err, ErrEvsHolderOffline) || !slices.Equal(test.poster.filed, one.filed) {
			t.Errorf("%s: %v, filed %v", name, err, test.poster.filed)
			continue
		}
		if len(one.filed) == 0 {
			continue
		}
		if restore, ok := test.poster.bodies[0].(*protocol.RepoRestore); !ok || !bytes.Equal(restore.GetDeletionId(), deletion.GetDeletionId()) {
			t.Errorf("%s: filed %v", name, test.poster.bodies[0])
		}
		deletion.RestoredAt = 4
		if err := repo.Restore(t.Context()); !errors.Is(err, ErrEvsHolderOffline) || len(test.poster.filed) != 1 {
			t.Errorf("%s, asked for again: %v, filed %v", name, err, test.poster.filed)
		}
	}
}
