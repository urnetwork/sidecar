//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// What a device keeps aside as its pins fall to an export (evs_imported_aside.go).

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"testing"
	"time"
)

// What the queue sets aside of the world's repo: each path's content, and the records in the order kept.
func evsImportedTestAside(t *testing.T, client *EvsClient) (map[string]string, []*evsQueueRecord) {
	t.Helper()
	queue := client.writeQueue()
	records, _, err := queue.aside()
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string]string{}
	for _, record := range records {
		for _, write := range record.Writes {
			if write.Content == nil {
				t.Fatalf("%s is set aside with no content", write.Path)
			}
			blob, err := queue.contentBlob(record.RepoId, record.QueueId, write.Content, client.newBlobBudget())
			if err != nil {
				t.Fatal(err)
			}
			content, err := io.ReadAll(blob.Reader())
			blob.Close()
			if err != nil {
				t.Fatal(err)
			}
			contents[write.Path] = string(content)
		}
	}
	return contents, records
}

// A device whose store another device holds keeps aside, before its pins fall to an export, each file's version past the
// export that its cache still holds: read back whole, on the device started again too, counted as left and not as
// waiting for the holder, and delivered nowhere. A version its cache does not hold is counted as not here, one the
// export holds is neither, and one whose key an erasure destroyed is not kept.
func TestEvsImportKeepsWhatTheDeviceStillHoldsAside(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	world.push(&evsTestChange{path: "c.txt", content: []byte("c after the export")})
	first := newStorageCurrentRemoteTestHolder(t, check.site)
	was := newStorageCurrentRemoteTestDevice(t, first, nil)
	store := newEvsTestStore(t)
	device := evsTestReaderThrough(t, world, check.site, store, world.gkm, evsTestId("device"))
	storageCurrentRemoteTestUse(t, device, was)
	read := func(test *evsTestClient, path string, want string) {
		t.Helper()
		content, _, err := evsReadOfflineTestRead(t.Context(), test, world.repoId, &EvsReadArgs{Path: path, NoWait: true})
		if err != nil || string(content) != want {
			t.Fatalf("%s: %q %v, want %q", path, content, err, want)
		}
	}
	read(device, "a.txt", "a after the export")
	read(device, "b.txt", "b after the export")
	read(device, "c.txt", "c after the export")
	// the cache lost one, as an eviction loses it
	dropped := evsTestRecordOf(t, device, world, "c.txt")
	cache := device.client.mirrorCache()
	func() {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		pathKey := cache.pathKeyOf(world.repoId, world.refId, "c.txt")
		if err := cache.removeWithLock(world.repoId, cache.versionName(pathKey, dropped.EntryVersion), cache.pathPage(pathKey)); err != nil {
			t.Fatal(err)
		}
	}()

	second := newStorageCurrentRemoteTestHolder(t, check.site)
	second.genesis = storageCurrentTestGenesis("the store the export came into")
	now := newStorageCurrentRemoteTestDevice(t, second, nil)
	storageCurrentRemoteTestUse(t, device, now)
	check.bringBack(t, check.admin)
	read(device, "a.txt", "a 2")
	read(device, "b.txt", "b 1")

	started := evsTestReaderThrough(t, world, check.site, store, world.gkm, evsTestId("device"))
	storageCurrentRemoteTestUse(t, started, now)
	for label, test := range map[string]*evsTestClient{"the device": device, "the device started again": started} {
		contents, records := evsImportedTestAside(t, test.client)
		if len(contents) != 2 || contents["a.txt"] != "a after the export" || contents["b.txt"] != "b after the export" {
			t.Fatalf("%s sets aside %q", label, contents)
		}
		for _, record := range records {
			if !bytes.Equal(record.Source.GenesisSha256[:], first.genesis) || record.Aside.MigrationId != evsTestId("migration") || record.Aside.CommitVersion <= check.version {
				t.Errorf("%s: a version set aside: %+v %+v", label, record.Source, record.Aside)
			}
		}
		status, err := test.client.QueueStatus()
		if err != nil || status.Count != 0 || status.Text != "" {
			t.Errorf("%s says %+v waits: %v", label, status, err)
		}
		state := &SidecarStorageState{Mode: string(StorageModeNetwork)}
		test.client.fillQueueStatus(state)
		test.client.fillImportStatus(state)
		if state.Queued != 0 || state.Left != 2 || !state.ImportExport.Equal(check.at) || state.ImportKept != 2 || state.ImportUnkept != 1 {
			t.Errorf("%s: the storage status %+v", label, state)
		}
	}
	runtime.KeepAlive(was)
	runtime.KeepAlive(now)
}

// A change that waited for the store the export was taken from is set aside as it was made: it goes to no other store,
// and to that one should the network use it again.
func TestEvsImportSetsAWaitingChangeAside(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left := writer.holder.genesis
	writer.holder.goAway()
	queueId := writer.queue(t, "notes.txt", []byte("written away from the holder"), 1, nil)
	writer.holder.genesis = [32]byte{2}
	writer.hold(t)
	queue := writer.test.client.writeQueue()
	for range 2 {
		// again as after a stop
		paths, waited, err := queue.asideOf(writer.world.repoId, evsTestId("migration"), left[:])
		if err != nil || waited != 1 || len(paths) != 0 {
			t.Fatalf("the changes that waited: %v %d %v", paths, waited, err)
		}
	}
	contents, records := evsImportedTestAside(t, writer.test.client)
	if len(records) != 1 || records[0].QueueId != queueId || contents["notes.txt"] != "written away from the holder" {
		t.Fatalf("what is set aside: %q %+v", contents, records)
	}
	item := storageLeftItemOf(records[0], nil)
	if !item.Imported || item.Kind != StorageLeftKindFile || len(item.Names) != 1 || item.Names[0] != "notes.txt" {
		t.Errorf("the item shown: %+v", item)
	}
	if status, err := writer.test.client.QueueStatus(); err != nil || status.Count != 0 {
		t.Errorf("a change set aside still waits: %+v %v", status, err)
	}
}

// The storage status counts what an import set aside for as long as it is aside. Where the network uses the store it was
// taken from again, that storage is not said to have come back from an export, and the change that waited goes there and is
// counted no more.
func TestEvsImportCountsWhatIsStillAside(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left, joined := writer.holder.genesis, [32]byte{2}
	writer.holder.goAway()
	queueId := writer.queue(t, "notes.txt", []byte("written away from the holder"), 1, nil)
	client, repoId := writer.test.client, writer.world.repoId
	taken := &EvsImportTaken{
		MigrationId: evsTestId("migration"), SourceGenesisSha256: left[:], ExportTime: time.Date(2026, time.March, 2, 9, 0, 0, 0, time.UTC),
		Settled: true, Losses: []*EvsImportLoss{{RefId: writer.world.refId, FromVersion: 3, Version: 2}}, UnkeptCount: 1,
	}
	_, waited, err := client.writeQueue().asideOf(repoId, taken.MigrationId, left[:])
	if err != nil || waited != 1 {
		t.Fatalf("the import sets %d changes aside, %v", waited, err)
	}
	taken.KeptCount = waited
	if err := client.pins.keepImport(repoId, taken); err != nil {
		t.Fatal(err)
	}
	use := func(genesis [32]byte) {
		writer.holder.genesis = genesis
		writer.hold(t)
	}
	status := func(genesis [32]byte) *SidecarStorageState {
		config := client.args.Config
		client.args.Config = func() GkmAuthView { return &ConfigState{genesisChain: genesis} }
		defer func() { client.args.Config = config }()
		state := &SidecarStorageState{Mode: string(StorageModeNetwork)}
		client.fillQueueStatus(state)
		client.fillImportStatus(state)
		return state
	}
	use(joined)
	if state := status(joined); state.Left != 1 || state.ImportKept != 1 || state.ImportUnkept != 1 || !state.ImportExport.Equal(taken.ExportTime) {
		t.Errorf("at the store the export came into: %+v", state)
	}
	use(left)
	if state := status(left); !state.ImportExport.IsZero() || state.ImportUnkept != 0 {
		t.Errorf("at the store the export was taken from: %+v", state)
	}
	writer.holder.comeBack()
	writer.deliverAll(t, 4, false)
	writer.requireCommitted(t, queueId)
	use(joined)
	if state := status(joined); state.Left != 0 || state.ImportKept != 0 || state.ImportUnkept != 1 || !state.ImportExport.Equal(taken.ExportTime) {
		t.Errorf("once the change that waited is delivered: %+v", state)
	}
}

// Where the network uses the store the export was taken from again and its holder is away, the change that waited for it is
// one that waits for its holder: counted so, on the device started again too, and not among what is left over. It was
// counted as left over by a status that named no import any more, so nothing said that it waits.
func TestEvsImportCountsAWaitingChangeForItsStoreInUseAgain(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left, joined := writer.holder.genesis, [32]byte{2}
	writer.holder.goAway()
	queueId := writer.queue(t, "notes.txt", []byte("written away from the holder"), 1, nil)
	if _, waited, err := writer.test.client.writeQueue().asideOf(writer.world.repoId, evsTestId("migration"), left[:]); err != nil || waited != 1 {
		t.Fatalf("the import sets %d changes aside, %v", waited, err)
	}
	check := func(when string, genesis [32]byte, queued int, aside int) {
		t.Helper()
		writer.holder.genesis = genesis
		writer.hold(t)
		client := writer.test.client
		config := client.args.Config
		client.args.Config = func() GkmAuthView { return &ConfigState{genesisChain: genesis} }
		defer func() { client.args.Config = config }()
		status, err := client.QueueStatus()
		if err != nil || status.Count != queued || (status.Text != "") != (0 < queued) {
			t.Errorf("%s: the queue says %+v, %v", when, status, err)
		}
		if err := client.pins.keepImport(writer.world.repoId, &EvsImportTaken{
			MigrationId: evsTestId("migration"), SourceGenesisSha256: left[:], ExportTime: time.Date(2026, time.March, 2, 9, 0, 0, 0, time.UTC),
			Settled: true, Losses: []*EvsImportLoss{{RefId: writer.world.refId, FromVersion: 3, Version: 2}}, KeptCount: 1,
		}); err != nil {
			t.Fatal(err)
		}
		state := &SidecarStorageState{Mode: string(StorageModeNetwork)}
		client.fillQueueStatus(state)
		client.fillImportStatus(state)
		if state.Queued != queued || state.Left != aside || state.ImportKept != aside {
			t.Errorf("%s: the storage status %+v", when, state)
		}
		records, _, err := client.writeQueue().leftBehind(genesis, false)
		if err != nil || len(records) != aside {
			t.Errorf("%s: %d changes are left over, %v", when, len(records), err)
		}
	}
	for _, when := range []string{"", "started again, "} {
		check(when+"at the store the export came into", joined, 0, 1)
		check(when+"at the store the export was taken from", left, 1, 0)
		writer.restart(t)
	}
	writer.holder.comeBack()
	writer.deliverAll(t, 4, false)
	writer.requireCommitted(t, queueId)
	check("delivered", left, 0, 0)
	check("delivered, at the store the export came into", joined, 0, 0)
}

// Commits a file through writer, and sets its version aside in the writer's queue as an import does that takes it: the
// store it was made for, which is still in use.
func evsImportedTestKeepAside(t *testing.T, writer *evsQueueTestWriter, path string, content []byte) evsCacheStoreRef {
	t.Helper()
	committed := writer.commit(t, path, content)
	source := evsCacheStoreRef{HolderId: writer.holder.holderId, GenesisSha256: writer.holder.genesis}
	kept := NewBlobWriter(newEvsTestStore(t), nil)
	if _, err := kept.Write(content); err != nil {
		t.Fatal(err)
	}
	blob, err := kept.Blob()
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	taken := &EvsImportTaken{MigrationId: evsTestId("migration"), SourceGenesisSha256: source.GenesisSha256[:]}
	cached := &evsCachedVersion{store: source, commitVersion: committed.Version, cachedAt: writer.test.clock.Now()}
	if err := writer.test.client.writeQueue().keepAside(writer.world.repoId, cached, path, EvsGitModeFile, blob, taken); err != nil {
		t.Fatal(err)
	}
	return source
}

// A queue that holds only what an import set aside has nothing to deliver, so its loop sleeps until something is queued:
// it asks for no retry, which woke the device every QueueRetryInterval for as long as the changes were kept.
func TestEvsQueueOfChangesSetAsideAsksForNoRetry(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	evsImportedTestKeepAside(t, writer, "notes.txt", []byte("one"))
	before := len(writer.test.clock.waited())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		runEvsQueueDelivery(ctx, client)
	}()
	// the loop takes a wake at the end of a round, and one more waits meanwhile: past the third, two rounds have ended
	for range 3 {
		client.writeQueue().wake <- struct{}{}
	}
	cancel()
	<-ended
	if waited := writer.test.clock.waited()[before:]; len(waited) != 0 {
		t.Fatalf("the loop waits %v to try again", waited[0])
	}
	if contents, records := evsImportedTestAside(t, client); len(records) != 1 || contents["notes.txt"] != "one" {
		t.Fatalf("the queue sets aside %q", contents)
	}
}

// A file's version that an import set aside committed once, in the store it was made for. It is no change that waits
// there, also where that store is in use again: no delivery sends it once more, no write goes behind it, and a removal
// of its path needs nothing before it.
func TestEvsImportAsideVersionHoldsNothingBack(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	source := evsImportedTestKeepAside(t, writer, "notes.txt", []byte("one"))
	queue := client.writeQueue()
	stands := func(when string) {
		t.Helper()
		if contents, records := evsImportedTestAside(t, client); len(records) != 1 || contents["notes.txt"] != "one" {
			t.Fatalf("%s the queue sets aside %q", when, contents)
		}
	}
	stands("as the import is taken")
	pushes := writer.holder.pushCount()
	if err := client.DeliverQueue(t.Context()); err != nil || writer.holder.pushCount() != pushes {
		t.Fatalf("the queue delivered %d changes: %v", writer.holder.pushCount()-pushes, err)
	}
	stands("after a delivery")
	writer.commit(t, "other.txt", []byte("goes behind nothing"))

	writer.holder.goAway()
	removal, err := writer.writeWith(t, "notes.txt", nil, nil)
	if err != nil || removal.Queued == nil {
		t.Fatalf("a removal away from the holder: %+v, %v", removal, err)
	}
	picked, err := queue.pickRemoval(&source)
	if err != nil || picked == nil || picked.QueueId != removal.Queued.QueueId || picked.Writes[0].After != nil {
		t.Fatalf("the removal that makes room: %+v, %v", picked, err)
	}
	queue.release()
	writer.holder.comeBack()
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, removal.Queued.QueueId)
	stands("after the removal")
}
