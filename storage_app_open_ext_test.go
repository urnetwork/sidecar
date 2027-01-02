//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a person deleted leaves an app's own store (§11.13.1's work row, §11.12's shred): the store is this system's
// disk, the engines are the ones a host links, and the repo's deletion is as far as evs takes it in the request, so
// the rest is the store's jobs. They run while the app is in front and only then, and a run the app's closing cut off
// is finished at the next opening. Each check reads the folder itself, not the store's answers. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/storageengines"
)

// The segments each repo of these tests has.
const storageAppTestSegmentCount = 6

// A repo in a store's folder, with a text its every object holds.
type storageAppTestRepo struct {
	id   sidecar.Id
	text string
}

// The phone's first use of its store: the Genesis and base 1 of its network's log, without which no job judges a repo.
func startStorageAppTestLog(t *testing.T, phone *sidecar.StorageAppTestPhone, running *sidecar.Sidecar, service *sidecar.StorageService) {
	t.Helper()
	holderId := running.Identity().SidecarId
	handle := sidecar.NewStorageInProcessStoreHandle(
		sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId, Name: "phone"}, service,
		&sidecar.StoragePeer{NetworkId: phone.NetworkId(), ClientId: sidecar.NewId(), SidecarId: holderId, InProcess: true})
	logClient, err := handle.LogClient()
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := sidecartest.NewFakeBlobs(nil, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	world := sidecartest.NewConfigLogSuiteWorldFor(t.Context(), cluster, phone.NetworkId(), sidecar.NewId(), holderId)
	header, rows, genesis, pushes := world.BaseOne()
	if _, err := logClient.PostConfigProjection(t.Context(), &sidecar.ConfigBasePublish{
		SignedHeader: header, Rows: rows, Genesis: genesis, ConfigPushes: pushes,
	}); err != nil {
		t.Fatalf("the phone's first use: %v", err)
	}
}

// Puts a repo in the service's store: its objects of each kind a shred takes, their bytes holding text. deleted says
// whether its deletion is at the state that waits only for the store's jobs.
func putStorageAppTestRepo(t *testing.T, service *sidecar.StorageService, networkId sidecar.Id, text string, deleted bool) *storageAppTestRepo {
	t.Helper()
	repo := &storageAppTestRepo{id: sidecar.NewEvsRepoId(), text: text}
	blobs := service.Backend().BlobStore()
	metadata, err := blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	segments, err := blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	put := func(cluster sidecar.BlobCluster, key string, body []byte) {
		if _, err := cluster.PutIfNoneMatch(t.Context(), key, body, nil); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	message := func(message proto.Message) []byte {
		body, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	object := &protocol.EvsRepoObject{
		RepoId: repo.id.Bytes(), NetworkId: networkId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		State: protocol.EvsRepoState_EVS_REPO_ACTIVE, StateMs: time.Now().Add(-time.Hour).UnixMilli(), Format: 1,
	}
	if deleted {
		object.State, object.DeletionId = protocol.EvsRepoState_EVS_REPO_SHREDDING, sidecar.NewId().Bytes()
	}
	put(metadata, sidecar.EvsPlaceKey(repo.id), message(&protocol.EvsRepoPlacement{
		ClusterId: metadata.ClusterId(), CreatorSidecarId: sidecar.NewId().Bytes(),
	}))
	put(metadata, evsservice.RepoKey(repo.id), message(object))
	refId := sidecar.NewId()
	put(metadata, evsservice.SlotKey(repo.id, sidecar.NewId()), []byte(text+" key"))
	put(metadata, evsservice.HeadKey(repo.id, refId), []byte(text+" head"))
	put(metadata, evsservice.LogPageKey(repo.id, refId, 0), []byte(text+" log"))
	for i := range storageAppTestSegmentCount {
		body := []byte(text + strings.Repeat(" segment", 1+i))
		put(segments, evsservice.SegmentKey(repo.id, sha256.Sum256(body)), body)
	}
	return repo
}

// The files of the folder that are the repo's content: named for it, its repo/ and place/ records aside, or holding
// its text wherever they are.
func (self *storageAppTestRepo) files(t *testing.T, folder string) []string {
	t.Helper()
	files := []string{}
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || runtime.GOOS == "windows" && entry.Name() == "lock" {
			// Windows lets nobody read the lock file of a store that is open, which says nothing
			return ignoreStorageAppTestGone(err)
		}
		body, err := sidecar.ReadRemovableTestFile(path)
		if err != nil {
			return ignoreStorageAppTestGone(err)
		}
		name := filepath.ToSlash(path)
		named := strings.Contains(name, sidecar.EvsKeyId(self.id)) && !strings.Contains(name, "/repo/") && !strings.Contains(name, "/place/")
		if named || bytes.Contains(body, []byte(self.text)) {
			files = append(files, name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// A file the store removed while the folder was read is no fault.
func ignoreStorageAppTestGone(err error) error {
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Waits until the folder holds none of the repo's content.
func (self *storageAppTestRepo) awaitGone(t *testing.T, folder string) {
	t.Helper()
	for end := time.Now().Add(sidecartest.Scaled(30 * time.Second)); ; runtime.Gosched() {
		files := self.files(t, folder)
		if len(files) == 0 {
			return
		}
		if end.Before(time.Now()) {
			t.Fatalf("%d files of the deleted repo are still in the folder: %q", len(files), files)
		}
	}
}

// A folder of this system's disk for a store.
func newStorageAppTestFolder(t *testing.T) (string, sidecar.StorageFs) {
	t.Helper()
	folder := t.TempDir()
	disk, err := sidecar.NewStorageOsFs(folder)
	if err != nil {
		t.Fatal(err)
	}
	return folder, disk
}

// Checks that the store's reconciler, which queues again every deletion a store has not finished, is due and waits, as
// every job does while the app is not in front: the tasks start what is due before the call that made it due returns.
func checkStorageAppTestWaits(t *testing.T, service *sidecar.StorageService) {
	t.Helper()
	tasks := service.Host().Tasks.(*sidecar.StorageTasks)
	if jobs := tasks.Running(); len(jobs) != 0 {
		t.Fatalf("jobs run with the app in the background: %q", jobs)
	}
	if !slices.ContainsFunc(tasks.PendingRequests(), func(request *sidecar.TaskRequest) bool {
		return request.Name == evsservice.EvsReconcileTaskName && !time.Now().Before(request.RunAt)
	}) {
		t.Fatal("the reconciler is not waiting for the app")
	}
}

// A deleted repo's keys, records and segments stay in the folder while the app is in the background and are gone from it
// once the app was in front; the repo beside it loses nothing.
func TestStorageAppDeletesFromItsFolderOnceInFront(t *testing.T) {
	phone := sidecar.NewStorageAppTestPhone(t)
	folder, disk := newStorageAppTestFolder(t)
	running, service := phone.Open(t, storageengines.New(nil), disk)
	startStorageAppTestLog(t, phone, running, service)
	deleted := putStorageAppTestRepo(t, service, phone.NetworkId(), "the diary the person deleted", true)
	kept := putStorageAppTestRepo(t, service, phone.NetworkId(), "the diary the person kept", false)
	want := storageAppTestSegmentCount + 3
	if files := deleted.files(t, folder); len(files) != want {
		t.Fatalf("the folder shows %d files of the deleted repo, want %d: %q", len(files), want, files)
	}

	checkStorageAppTestWaits(t, service)
	running.SetForeground(true)
	deleted.awaitGone(t, folder)
	if files := kept.files(t, folder); len(files) != want {
		t.Fatalf("the shred left %d files of the repo beside it, want %d: %q", len(files), want, files)
	}
}

// The app closes while the store removes a deleted repo's files: the run stops, the files it had not reached stay, and
// the next opening finishes them, whether the person comes back to the same process or the app starts again.
func TestStorageAppFinishesADeletionItsClosingCutOff(t *testing.T) {
	for _, restart := range []bool{false, true} {
		name := "same process"
		if restart {
			name = "started again"
		}
		t.Log(name)
		phone := sidecar.NewStorageAppTestPhone(t)
		folder, disk := newStorageAppTestFolder(t)
		hooks := &storageTestHooks{}
		hooked := &storageTestHookFs{StorageFs: disk, hooks: hooks}
		running, service := phone.Open(t, storageengines.New(nil), hooked)
		startStorageAppTestLog(t, phone, running, service)
		deleted := putStorageAppTestRepo(t, service, phone.NetworkId(), "the diary the person deleted", true)
		before := len(deleted.files(t, folder))

		// the app closes as the store is about to remove the repo's first segment
		reached, closed := make(chan struct{}), make(chan struct{})
		hooks.arm(sidecartest.FakeFsRemove, "seg/", func() {
			close(reached)
			<-closed
		})
		running.SetForeground(true)
		select {
		case <-reached:
		case <-time.After(sidecartest.Scaled(30 * time.Second)):
			close(closed)
			t.Fatal("the store never came to the segments")
		}
		running.SetForeground(false)
		close(closed)
		tasks := service.Host().Tasks.(*sidecar.StorageTasks)
		for end := time.Now().Add(sidecartest.Scaled(30 * time.Second)); 0 < len(tasks.Running()); runtime.Gosched() {
			if end.Before(time.Now()) {
				t.Fatalf("jobs still run after the app closed: %q", tasks.Running())
			}
		}
		left := len(deleted.files(t, folder))
		if left == 0 || before <= left {
			t.Fatalf("%d of %d files left: the closing cut nothing off", left, before)
		}

		if restart {
			phone.Close(t, running)
			running, service = phone.Open(t, storageengines.New(nil), hooked)
			checkStorageAppTestWaits(t, service)
		}
		if files := deleted.files(t, folder); len(files) != left {
			t.Fatalf("%d files left with the app closed, want the %d the closing left", len(files), left)
		}
		running.SetForeground(true)
		deleted.awaitGone(t, folder)
	}
}
