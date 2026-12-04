//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The local backend's crashes (FS-127's backend clauses, FI-1, FI-31; §11.13.1's backend row). One run of writes of each
// kind is cut at every step it takes on the disk, its opening among them, by a power cut, by its process's death before
// and after the step, and by a step that fails or whose answer is lost. However it is cut:
//
//   - the store opens again from its directory alone;
//   - every write that answered is there, and each that did not is there whole or not at all;
//   - what the opened store shows is durable: a power cut then changes nothing of it;
//   - nothing of what was being written stays.
//
// On T2's disk, which drops what no sync covered, and again on one that keeps unsynced names.

package sidecar_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What a name of the store holds when it holds nothing.
const storageCrashAbsent = "<absent>"

// What each key and control file may hold: what the last write of it that answered put there, and what any write after
// it that did not answer would have.
type storageCrashModel struct {
	stateLock sync.Mutex
	mayHolds  map[string][]string
}

// A write of name begins: name may now hold body too.
func (self *storageCrashModel) begin(name string, body string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.mayHolds[name] == nil {
		self.mayHolds[name] = []string{storageCrashAbsent}
	}
	self.mayHolds[name] = append(self.mayHolds[name], body)
}

// The write answered: name holds body and nothing else.
func (self *storageCrashModel) end(name string, body string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mayHolds[name] = []string{body}
}

// Whether the store's contents are ones the model allows.
func (self *storageCrashModel) check(contents map[string]string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for name, body := range contents {
		if !slices.Contains(self.mayHolds[name], body) {
			return fmt.Errorf("%s holds %q, want one of %q", name, body, self.mayHolds[name])
		}
	}
	for name, mayHold := range self.mayHolds {
		if _, ok := contents[name]; !ok && !slices.Contains(mayHold, storageCrashAbsent) {
			return fmt.Errorf("%s is gone, want one of %q", name, mayHold)
		}
	}
	return nil
}

// The run: opens the store and writes, replaces, streams and deletes objects of each family, in directories new and
// old, and its control files. An error ends it, since a caller that cannot tell what a write did stops to read.
func runStorageCrashWrites(storageFs sidecar.StorageFs, model *storageCrashModel) error {
	ctx := context.Background()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend, err := sidecar.OpenStorageBackend(storageFs, storageTestDirectory, clock, nil)
	if err != nil {
		return err
	}
	defer backend.Close()
	store := backend.BlobStore()
	metadata, err := store.FirstCluster()
	if err != nil {
		return err
	}
	segments, err := store.SegmentCluster()
	if err != nil {
		return err
	}
	etags := map[string]string{}
	create := func(key string, body string) error {
		model.begin(key, body)
		etag, err := metadata.PutIfNoneMatch(ctx, key, []byte(body), &sidecar.BlobPutOptions{Metadata: map[string]string{"origin": "1.p"}})
		if err != nil {
			return err
		}
		etags[key] = etag
		model.end(key, body)
		return nil
	}
	replace := func(key string, body string) error {
		model.begin(key, body)
		etag, err := metadata.PutIfMatch(ctx, key, etags[key], []byte(body), nil)
		if err != nil {
			return err
		}
		etags[key] = etag
		model.end(key, body)
		return nil
	}
	stream := func(key string, body string) error {
		model.begin(key, body)
		sum := sha256.Sum256([]byte(body))
		if _, err := segments.PutStream(ctx, key, strings.NewReader(body), int64(len(body)), sum[:]); err != nil {
			return err
		}
		model.end(key, body)
		return nil
	}
	remove := func(cluster sidecar.BlobCluster, key string) error {
		model.begin(key, storageCrashAbsent)
		if err := cluster.Delete(ctx, key); err != nil {
			return err
		}
		model.end(key, storageCrashAbsent)
		return nil
	}
	control := func(name string, body string) error {
		model.begin(name, body)
		if err := backend.WriteControl(ctx, name, []byte(body)); err != nil {
			return err
		}
		model.end(name, body)
		return nil
	}
	head := "head/" + storageTestRepo + "/" + storageTestRef
	slot := "slot/" + storageTestRepo + "/one"
	batch := "pb/2026120318/07/0000002a-00000001"
	segment := "seg/" + storageTestRepo + "/" + strings.Repeat("5e", 32)
	for _, write := range []func() error{
		func() error { return create("place/"+storageTestRepo, "local") },
		func() error { return create(head, "version 1") },
		func() error { return replace(head, "version 2") },
		func() error { return create(slot, "sealed keys") },
		func() error { return stream(segment, strings.Repeat("segment bytes ", 20)) },
		func() error { return create(batch, "a batch") },
		func() error { return replace(head, "version 3") },
		func() error {
			return create("log/"+storageTestRepo+"/"+storageTestRef+"/"+strings.Repeat("0", 20), "a log page")
		},
		func() error { return control("sequence", "8 bytes.") },
		// an erase's rewrite
		func() error { return replace(slot, "") },
		// an evacuation's delete, which empties three directories
		func() error { return remove(metadata, batch) },
		// and a batch of a later minute in one of them
		func() error { return create("pb/2026120318/08/0000002a-00000002", "a later batch") },
		func() error { return control("migrate/one", "a migration's record") },
		// GC's delete of an object by name
		func() error {
			info, err := segments.Head(ctx, segment)
			if err != nil {
				return err
			}
			model.begin(segment, storageCrashAbsent)
			if err := segments.Delete(sidecar.WithBlobUnmodified(ctx, info.LastModified), segment); err != nil {
				return err
			}
			model.end(segment, storageCrashAbsent)
			return nil
		},
		func() error { return control("sequence", "16 bytes in all.") },
		func() error {
			model.begin("migrate/one", storageCrashAbsent)
			if err := backend.DeleteControl(ctx, "migrate/one"); err != nil {
				return err
			}
			model.end("migrate/one", storageCrashAbsent)
			return nil
		},
		func() error { return replace(head, "version 4") },
	} {
		clock.Advance(time.Second)
		if err := write(); err != nil {
			return err
		}
	}
	return nil
}

// Runs the writes on a process of disk's, until they end or kill it, and ends the process.
func crashStorageWrites(disk *sidecartest.FakeFs, model *storageCrashModel) error {
	process := disk.Process(context.Background())
	var wait sync.WaitGroup
	var err error
	wait.Add(1)
	go func() {
		defer wait.Done()
		err = runStorageCrashWrites(process, model)
	}()
	wait.Wait()
	process.Kill()
	return err
}

// Everything the store of disk holds, as a process that opens it now reads it, the process ended again.
func readStorageCrashContents(disk *sidecartest.FakeFs) (map[string]string, error) {
	ctx := context.Background()
	process := disk.Process(ctx)
	defer process.Kill()
	backend, err := sidecar.OpenStorageBackend(process, storageTestDirectory, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	for _, file := range disk.Files(storageTestDirectory + "/.tmp") {
		if file != storageTestDirectory+"/"+storageTestIntentLayout {
			return nil, fmt.Errorf("%s was not swept", file)
		}
	}
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		return nil, err
	}
	contents := map[string]string{}
	objects, more, err := cluster.List(ctx, "", "", 1000)
	if err != nil || more {
		return nil, fmt.Errorf("list: more %t, %w", more, err)
	}
	for _, object := range objects {
		body, err := readStorageTestObject(ctx, cluster, object.Key)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", object.Key, err)
		}
		contents[object.Key] = body
	}
	records, more, err := backend.MigrateControls(ctx, "", 1000)
	if err != nil || more {
		return nil, fmt.Errorf("records: more %t, %w", more, err)
	}
	for _, name := range append(records, "sequence") {
		body, err := backend.ReadControl(ctx, name)
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		contents[name] = string(body)
	}
	return contents, nil
}

// The invariants of the file header, on a disk whose writes were cut.
func checkStorageCrash(disk *sidecartest.FakeFs, model *storageCrashModel) error {
	// what a power cut now would leave is no less a store than what stands
	durable, err := readStorageCrashContents(disk.Durable())
	if err != nil {
		return fmt.Errorf("after a power cut: %w", err)
	}
	if err := model.check(durable); err != nil {
		return fmt.Errorf("after a power cut: %w", err)
	}
	contents, err := readStorageCrashContents(disk)
	if err != nil {
		return err
	}
	if err := model.check(contents); err != nil {
		return err
	}
	// what was served is durable
	disk.PowerLoss()
	after, err := readStorageCrashContents(disk)
	if err != nil {
		return fmt.Errorf("a power cut after the reopen: %w", err)
	}
	if !maps.Equal(contents, after) {
		return fmt.Errorf("a power cut after the reopen: held %q, then %q", contents, after)
	}
	return nil
}

// The disks the sweeps run on.
func storageCrashDiskSettings() []*sidecartest.FakeFsSettings {
	return []*sidecartest.FakeFsSettings{
		sidecartest.DefaultFakeFsSettings(),
		{KeepUnsyncedNames: true},
	}
}

func newStorageCrashModel() *storageCrashModel {
	return &storageCrashModel{mayHolds: map[string][]string{}}
}

// How many steps the run takes on an untouched disk, where every write answers.
func countStorageCrashSteps(t *testing.T) int {
	t.Helper()
	disk := sidecartest.NewFakeFs(nil, nil)
	model := newStorageCrashModel()
	if err := crashStorageWrites(disk, model); err != nil {
		t.Fatal(err)
	}
	stepCount := len(disk.Faults().WriteResults(sidecartest.FaultOpFs))
	if err := checkStorageCrash(disk, model); err != nil {
		t.Fatal(err)
	}
	for name, mayHold := range model.mayHolds {
		if len(mayHold) != 1 {
			t.Fatalf("%s may hold %q after writes that all answered", name, mayHold)
		}
	}
	if stepCount < 100 {
		t.Fatalf("%d steps: the run proves little", stepCount)
	}
	return stepCount
}

// FS-127, FI-31: a cut at each step of the run, of each kind.
func TestStorageBackendCutAtEveryStep(t *testing.T) {
	stepCount := countStorageCrashSteps(t)
	for _, settings := range storageCrashDiskSettings() {
		for _, result := range []sidecartest.FaultResult{
			sidecartest.PowerLoss, sidecartest.CrashBeforeApply, sidecartest.CrashAfterApply,
			sidecartest.FailBeforeApply, sidecartest.ApplyThenDrop,
		} {
			for step := 1; step <= stepCount; step += 1 {
				disk := sidecartest.NewFakeFs(nil, settings)
				if _, err := disk.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpFs, Nth: step, Result: result}); err != nil {
					t.Fatal(err)
				}
				model := newStorageCrashModel()
				crashStorageWrites(disk, model)
				if unfired := disk.Faults().Unfired(); len(unfired) != 0 {
					t.Fatalf("%s at step %d of %d never fired", result, step, stepCount)
				}
				if err := checkStorageCrash(disk, model); err != nil {
					t.Errorf("%s at step %d, names kept %t: %v", result, step, settings.KeepUnsyncedNames, err)
				}
			}
		}
	}
}

// The store's own opening after a kill, cut at each of its steps in turn, opens the third time as if it had not been.
func TestStorageBackendCutWhileItOpensAgain(t *testing.T) {
	stepCount := countStorageCrashSteps(t)
	for _, settings := range storageCrashDiskSettings() {
		for _, result := range []sidecartest.FaultResult{sidecartest.PowerLoss, sidecartest.CrashAfterApply, sidecartest.FailBeforeApply} {
			for step := 1; step <= stepCount; step += 1 {
				for openStep := 1; ; openStep += 1 {
					disk := sidecartest.NewFakeFs(nil, settings)
					if _, err := disk.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpFs, Nth: step, Result: sidecartest.CrashAfterApply}); err != nil {
						t.Fatal(err)
					}
					model := newStorageCrashModel()
					crashStorageWrites(disk, model)
					disk.Faults().Clear()
					if _, err := disk.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpFs, Nth: openStep, Result: result}); err != nil {
						t.Fatal(err)
					}
					process := disk.Process(context.Background())
					var wait sync.WaitGroup
					wait.Add(1)
					go func() {
						defer wait.Done()
						sidecar.OpenStorageBackend(process, storageTestDirectory, nil, nil)
					}()
					wait.Wait()
					process.Kill()
					isCut := len(disk.Faults().Unfired()) == 0
					disk.Faults().Clear()
					if err := checkStorageCrash(disk, model); err != nil {
						t.Errorf("killed at step %d, then %s at step %d of the open, names kept %t: %v", step, result, openStep, settings.KeepUnsyncedNames, err)
					}
					if !isCut {
						break
					}
				}
			}
		}
	}
}

// The twin that keeps the checks honest: a store whose process dies after its rename and before its directory's sync
// shows the new head, and without the notes of commits under way a power cut would take that head back once a device
// had read it. The notes make the next open sync it first; with the notes gone, the check above fails.
func TestStorageBackendNotesAreWhatKeepsAServedHead(t *testing.T) {
	head := "head/" + storageTestRepo + "/" + storageTestRef
	for _, isNoted := range []bool{true, false} {
		disk := sidecartest.NewFakeFs(nil, nil)
		// the last rename of the head is the run's last write
		if _, err := disk.Faults().Add(&sidecartest.FaultPlan{
			Op: sidecartest.FaultOpFs, KeyPrefix: sidecartest.FakeFsRename + "/" + head, Nth: 4, Result: sidecartest.CrashAfterApply,
		}); err != nil {
			t.Fatal(err)
		}
		model := newStorageCrashModel()
		crashStorageWrites(disk, model)
		if len(disk.Faults().Unfired()) != 0 {
			t.Fatal("the head's last rename was never reached")
		}
		if !isNoted {
			disk.Plant(storageTestDirectory+"/.tmp/commits", nil)
		}
		err := checkStorageCrash(disk, model)
		if isNoted && err != nil || !isNoted && err == nil {
			t.Fatalf("noted %t: %v", isNoted, err)
		}
	}
}

// A process that dies writing a note leaves one the next open passes by, and so is any other damage to the notes.
func TestStorageBackendPassesByDamagedNotes(t *testing.T) {
	for _, notes := range [][]byte{
		{},
		{0, 5},
		make([]byte, 4096),
		append([]byte{0xff, 0xff}, make([]byte, 8000)...),
		append([]byte{0, 11, 1, 2, 3, 4, 5, 6, 7, 8}, "head/../../x"...),
	} {
		disk := sidecartest.NewFakeFs(nil, nil)
		backend := openTestStorage(t, disk, nil)
		putStorageTestObject(t, storageTestCluster(t, backend), "head/a/b", "v1")
		if err := backend.Close(); err != nil {
			t.Fatal(err)
		}
		disk.Plant(storageTestDirectory+"/.tmp/commits", notes)
		wantStorageTestObject(t, storageTestCluster(t, openTestStorage(t, disk, nil)), "head/a/b", "v1")
	}
}

// Writers of several keys at once, killed or cut together at a step of any of them, leave a store that holds what each
// was answered.
func TestStorageBackendCutUnderManyWriters(t *testing.T) {
	const writerCount = 6
	const writeCount = 8
	// each writer's own head, in a directory they share and one of its own in turn
	key := func(writer int, round int) string {
		return fmt.Sprintf("head/%d/%d", round%2*(writer+1), writer)
	}
	run := func(storageFs sidecar.StorageFs, model *storageCrashModel) {
		backend, err := sidecar.OpenStorageBackend(storageFs, storageTestDirectory, nil, nil)
		if err != nil {
			return
		}
		cluster, err := backend.BlobStore().FirstCluster()
		if err != nil {
			return
		}
		var wait sync.WaitGroup
		for writer := range writerCount {
			wait.Add(1)
			go func() {
				defer wait.Done()
				for round := range writeCount {
					name := key(writer, round)
					body := fmt.Sprint(writer, "-", round)
					model.begin(name, body)
					if _, err := cluster.PutIfNoneMatch(context.Background(), name, []byte(body), nil); err != nil {
						return
					}
					model.end(name, body)
					// the last round of each directory keeps its file
					if round < writeCount-2 {
						model.begin(name, storageCrashAbsent)
						if err := cluster.Delete(context.Background(), name); err != nil {
							return
						}
						model.end(name, storageCrashAbsent)
					}
				}
			}()
		}
		wait.Wait()
		backend.Close()
	}
	for _, settings := range storageCrashDiskSettings() {
		for _, result := range []sidecartest.FaultResult{sidecartest.PowerLoss, sidecartest.CrashAfterApply, sidecartest.FailBeforeApply} {
			for step := 1; step <= 400; step += 7 {
				disk := sidecartest.NewFakeFs(nil, settings)
				if _, err := disk.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpFs, Nth: step, Result: result}); err != nil {
					t.Fatal(err)
				}
				model := newStorageCrashModel()
				process := disk.Process(context.Background())
				// on a goroutine of its own, which a cut while the store opens ends
				var wait sync.WaitGroup
				wait.Add(1)
				go func() {
					defer wait.Done()
					run(process, model)
				}()
				wait.Wait()
				process.Kill()
				if err := checkStorageCrash(disk, model); err != nil {
					t.Errorf("%s at step %d, names kept %t: %v", result, step, settings.KeepUnsyncedNames, err)
				}
			}
		}
	}
}
