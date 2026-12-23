// The network log under every kind of end (DESIGN-COMPUTE §53.2; MANY-1, MANY-2): killed or cut at each step, failed at
// each step, damaged at each byte. Every run is held to one rule: what the stores hold after a restart is what they
// held after some whole prefix of the batches, and that prefix ends at or past the last batch a Wait answered nil for.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// One step of a workload.
type networkLogTestStep struct {
	// files by name, whose first segment is their store, written as one batch, "" removing one
	files map[string]string
	// keeps on without waiting, as a writer that let its lock go does
	isUnwaited bool
	// writes or removes the one file as a store does by itself
	isDirect bool
	// removes the store's directory of this name
	removeDirectory string
	checkpoints     bool
}

// A workload with each thing the log does: batches over two stores, a file replaced and removed in and across batches,
// appends that share a sync, a batch longer than one record, direct writes and removals of a file the log holds, a
// directory's removal and checkpoints between them.
func networkLogTestSteps() []networkLogTestStep {
	return []networkLogTestStep{
		{files: map[string]string{"one/a": "a1", "two/b": "b1"}},
		{files: map[string]string{"one/a": "a2"}, isUnwaited: true},
		{files: map[string]string{"one/deep/c": "c1", "two/b": ""}, isUnwaited: true},
		{files: map[string]string{"one/a": "a3", "two/d": "d1"}},
		{files: map[string]string{"one/a": "a4 direct"}, isDirect: true},
		{files: map[string]string{"one/deep/c": "c2", "two/e": strings.Repeat("e", 3*networkLogRecordByteCount/2)}},
		{checkpoints: true},
		{files: map[string]string{"one/a": "a5", "one/deep/c": ""}, isUnwaited: true},
		{files: map[string]string{"one/deep/f": "f1"}},
		{files: map[string]string{"two/d": ""}, isDirect: true},
		{files: map[string]string{"one/deep/f": "f2"}},
		{removeDirectory: "deep"},
		{files: map[string]string{"one/deep/g": "g1", "two/e": "e2"}},
	}
}

// What the workload's stores hold after each step, and how far a caller knows it to be durable.
type networkLogTestRun struct {
	states  []map[string]string
	durable int
	// the step that failed was a store's own, which a failed directory sync leaves readable and not durable
	isDirectFailed bool
}

// The two stores by name.
func networkLogTestStores(t *testing.T, instance *SidecarInstance) map[string]SidecarStore {
	t.Helper()
	return map[string]SidecarStore{
		"one": storeOf(t, instance, testNetworkId, "one"),
		"two": storeOf(t, instance, testNetworkId, "two"),
	}
}

// Takes a step's changes in order, so a run repeats.
func networkLogTestBatch(stores map[string]SidecarStore, files map[string]string) *SidecarStoreBatch {
	batch := NewSidecarStoreBatch(stores["one"])
	for _, name := range slices.Sorted(maps.Keys(files)) {
		store, inner, _ := strings.Cut(name, "/")
		if files[name] == "" {
			batch.Remove(stores[store], inner)
		} else {
			batch.Put(stores[store], inner, []byte(files[name]))
		}
	}
	return batch
}

// Runs the workload until a step fails, answering that failure. The model takes a batch at its append, and knows it to
// be durable at its Wait: a later step's Wait covers it, since the log keeps its order.
func runNetworkLogTest(stores map[string]SidecarStore, steps []networkLogTestStep) (*networkLogTestRun, error) {
	run := &networkLogTestRun{states: []map[string]string{{}}}
	advance := func(change func(state map[string]string)) {
		state := maps.Clone(run.states[len(run.states)-1])
		change(state)
		run.states = append(run.states, state)
	}
	for _, step := range steps {
		switch {
		case step.checkpoints:
			if err := CheckpointSidecarStore(stores["one"]); err != nil {
				return run, err
			}
			run.durable = len(run.states) - 1
		case step.removeDirectory != "":
			advance(func(state map[string]string) {
				maps.DeleteFunc(state, func(name string, _ string) bool {
					return strings.HasPrefix(name, "one/"+step.removeDirectory+"/")
				})
			})
			if _, err := stores["one"].(*sealedStore).removeDirectory(step.removeDirectory); err != nil {
				run.isDirectFailed = true
				return run, err
			}
			run.durable = len(run.states) - 1
		default:
			advance(func(state map[string]string) {
				for name, content := range step.files {
					if content == "" {
						delete(state, name)
					} else {
						state[name] = content
					}
				}
			})
			if step.isDirect {
				for name, content := range step.files {
					store, inner, _ := strings.Cut(name, "/")
					change := sidecarStoreChange{store: stores[store], name: inner, content: []byte(content), isRemove: content == ""}
					if err := change.apply(); err != nil {
						run.isDirectFailed = true
						return run, err
					}
				}
				run.durable = len(run.states) - 1
				continue
			}
			commit, err := networkLogTestBatch(stores, step.files).Append()
			if err != nil {
				return run, err
			}
			if step.isUnwaited {
				continue
			}
			if err := commit.Wait(); err != nil {
				return run, err
			}
			run.durable = len(run.states) - 1
		}
	}
	return run, nil
}

// Every file the stores hold.
func readNetworkLogTestState(stores map[string]SidecarStore) (map[string]string, error) {
	state := map[string]string{}
	for storeName, store := range stores {
		entries, err := store.List("")
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			reader, err := store.Open(entry.Name)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", storeName, entry.Name, err)
			}
			content, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", storeName, entry.Name, err)
			}
			state[storeName+"/"+entry.Name] = string(content)
		}
	}
	return state, nil
}

// Holds a restarted instance to the rule, answering which prefix it holds.
func checkNetworkLogTestState(stores map[string]SidecarStore, run *networkLogTestRun) (int, error) {
	state, err := readNetworkLogTestState(stores)
	if err != nil {
		return 0, err
	}
	for i := len(run.states) - 1; run.durable <= i; i -= 1 {
		if maps.Equal(run.states[i], state) {
			return i, nil
		}
	}
	for i := range run.states {
		if maps.Equal(run.states[i], state) {
			return 0, fmt.Errorf("the stores hold state %d of %d, and %d was told durable", i, len(run.states)-1, run.durable)
		}
	}
	names := []string{}
	for name, content := range state {
		names = append(names, fmt.Sprintf("%s=%.12q", name, content))
	}
	slices.Sort(names)
	return 0, fmt.Errorf("the stores hold no state the batches made, at or past %d: %q", run.durable, names)
}

// An unlocked instance with the test network enrolled on backend, enrolling it the first time.
func openNetworkLogTestInstance(t *testing.T, backend SidecarStoreBackend, keyStore SidecarKeyStore) *SidecarInstance {
	t.Helper()
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if len(instance.Networks()) == 0 {
		enrollTestNetwork(t, instance, testNetworkId)
	}
	return instance
}

// A disk with the network enrolled and nothing else, and its key store.
func newNetworkLogTestDisk(t *testing.T) (*testDisk, *fakeKeyStore) {
	t.Helper()
	disk, keyStore := newTestDisk(), newFakeKeyStore()
	openNetworkLogTestInstance(t, disk, keyStore).Close()
	disk.reboot(testDiskCutAll)
	return disk, keyStore
}

// The bytes the test network's log holds.
func (self *testDisk) logByteCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for path, file := range self.files {
		if isNetworkLogPath(pathOfNetwork(path)) {
			count += len(file.content)
		}
	}
	return count
}

// A path within its network, "" for one of none.
func pathOfNetwork(path string) string {
	prefix := networkFilePath(testNetworkId, "")
	if len(path) < len(prefix) || path[:len(prefix)] != prefix {
		return ""
	}
	return path[len(prefix):]
}

// MANY-2: a cut or a kill at every step of appends, syncs, file writes, checkpoints and direct changes, under each thing a
// cut may leave.
func TestNetworkLogSurvivesACutAtEveryStep(t *testing.T) {
	enrolled, keyStore := newNetworkLogTestDisk(t)
	whole := enrolled.clone()
	instance := openNetworkLogTestInstance(t, whole, keyStore)
	openSteps := whole.steps
	if _, err := runNetworkLogTest(networkLogTestStores(t, instance), networkLogTestSteps()); err != nil {
		t.Fatal(err)
	}
	stepCount := whole.steps
	if stepCount <= openSteps {
		t.Fatal("the workload took no step")
	}
	t.Logf("%d steps, %d syncs", stepCount-openSteps, whole.syncCount())
	for dieAt := openSteps + 1; dieAt <= stepCount+1; dieAt += 1 {
		died := enrolled.clone()
		died.dieAt = dieAt
		run, err := runNetworkLogTest(networkLogTestStores(t, openNetworkLogTestInstance(t, died, keyStore)), networkLogTestSteps())
		if dieAt <= stepCount && !errors.Is(err, errKilled) && !died.dead {
			t.Fatalf("step %d of %d never came: %v", dieAt, stepCount, err)
		}
		trace := died.trace
		for _, cut := range testDiskCuts {
			restarted := died.clone()
			restarted.reboot(cut)
			instance := openNetworkLogTestInstance(t, restarted, keyStore)
			if _, err := checkNetworkLogTestState(networkLogTestStores(t, instance), run); err != nil {
				t.Fatalf("died at step %d (%s), cut %d: %v", dieAt, trace[len(trace)-1], cut, err)
			}
		}
	}
}

// A second cut while the first one's restart replays the log and goes on: what the restart held stays held.
func TestNetworkLogSurvivesACutDuringItsReplay(t *testing.T) {
	enrolled, keyStore := newNetworkLogTestDisk(t)
	steps := networkLogTestSteps()
	more := []networkLogTestStep{
		{files: map[string]string{"one/a": "after", "two/z": "z1"}, isUnwaited: true},
		{files: map[string]string{"two/z": "z2"}},
		{checkpoints: true},
	}
	// after the third batch, after the direct write, and at the end
	for _, stepCount := range []int{4, 5, len(steps)} {
		for _, firstCut := range []testDiskCut{testDiskCutAll, testDiskCutNone, testDiskCutHole} {
			// the last batch has no sync, so the replay finds a tail
			first := append(slices.Clone(steps[:stepCount]), networkLogTestStep{files: map[string]string{"two/tail": "t"}, isUnwaited: true})
			base := enrolled.clone()
			run, err := runNetworkLogTest(networkLogTestStores(t, openNetworkLogTestInstance(t, base, keyStore)), first)
			if err != nil {
				t.Fatal(err)
			}
			base.reboot(firstCut)

			second := func(dieAt int) (*testDisk, *networkLogTestRun, error) {
				disk := base.clone()
				disk.dieAt = dieAt
				instance := newInstanceOn(t, disk, keyStore)
				if err := instance.Unlock(nil); err != nil {
					return disk, run, err
				}
				stores := networkLogTestStores(t, instance)
				held, err := checkNetworkLogTestState(stores, run)
				if err != nil {
					if disk.dead {
						return disk, run, errKilled
					}
					return disk, run, err
				}
				next := &networkLogTestRun{states: []map[string]string{run.states[held]}}
				moreRun, err := runNetworkLogTest(stores, more)
				for _, state := range moreRun.states[1:] {
					merged := maps.Clone(run.states[held])
					maps.Copy(merged, state)
					next.states = append(next.states, merged)
				}
				next.durable = moreRun.durable
				return disk, next, err
			}
			whole, _, err := second(0)
			if err != nil {
				t.Fatal(err)
			}
			for dieAt := 1; dieAt <= whole.steps; dieAt += 1 {
				died, next, err := second(dieAt)
				if err != nil && !died.dead {
					t.Fatalf("restart after %d steps, step %d: %v", stepCount, dieAt, err)
				}
				for _, cut := range testDiskCuts {
					restarted := died.clone()
					restarted.reboot(cut)
					instance := openNetworkLogTestInstance(t, restarted, keyStore)
					if _, err := checkNetworkLogTestState(networkLogTestStores(t, instance), next); err != nil {
						t.Fatalf("after %d steps and cut %d, died again at step %d (%s), cut %d: %v", stepCount, firstCut, dieAt,
							died.trace[len(died.trace)-1], cut, err)
					}
				}
			}
		}
	}
}

// A step that fails with the machine still on, before or after it took: the batch it was for is in force only if its
// caller was told so, the writers after it go on, and a restart finds what the caller held.
func TestNetworkLogGoesOnAfterAFaultAtEveryStep(t *testing.T) {
	enrolled, keyStore := newNetworkLogTestDisk(t)
	whole := enrolled.clone()
	openSteps := func() int {
		stores := networkLogTestStores(t, openNetworkLogTestInstance(t, whole, keyStore))
		opened := whole.steps
		if _, err := runNetworkLogTest(stores, networkLogTestSteps()); err != nil {
			t.Fatal(err)
		}
		return opened
	}()
	for _, appliesFirst := range []bool{false, true} {
		for faultAt := openSteps + 1; faultAt <= whole.steps; faultAt += 1 {
			disk := enrolled.clone()
			disk.faultAt, disk.faultAppliesFirst = faultAt, appliesFirst
			stores := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))
			run, runErr := runNetworkLogTest(stores, networkLogTestSteps())
			faulted := disk.trace[faultAt-1]
			// what is in force now is what every reader sees and what the next writer builds on
			held, err := checkNetworkLogTestState(stores, run)
			if err != nil {
				t.Fatalf("fault at step %d (%s): %v", faultAt, faulted, err)
			}
			if runErr != nil {
				// the epoch moved or nothing was appended: a new batch goes in either way
				if err := networkLogTestBatch(stores, map[string]string{"one/last": "last"}).Commit(); err != nil {
					t.Fatalf("after a fault at step %d (%s) a batch does not go in: %v", faultAt, faulted, err)
				}
				next := &networkLogTestRun{}
				for i := run.durable; i < len(run.states); i += 1 {
					if i == held || run.isDirectFailed {
						state := maps.Clone(run.states[i])
						state["one/last"] = "last"
						next.states = append(next.states, state)
					}
				}
				run = next
			}
			disk.reboot(testDiskCutAll)
			restarted := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))
			if _, err := checkNetworkLogTestState(restarted, run); err != nil {
				t.Fatalf("restarted after a fault at step %d (%s): %v", faultAt, faulted, err)
			}
		}
	}
}

// Every byte of a segment damaged in turn: the network does not open, or it holds at least every batch but those of the
// last sync, whose damage no reader can tell from a tail a power cut left.
func TestNetworkLogDamageIsNeverTheEndOfTheLog(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	stores := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))
	steps := []networkLogTestStep{
		{files: map[string]string{"one/a": "a1"}},
		{files: map[string]string{"one/a": "a2", "two/b": "b1"}},
		{files: map[string]string{"two/b": "", "two/c": "c1"}},
		{files: map[string]string{"one/a": "a3"}},
	}
	run, err := runNetworkLogTest(stores, steps)
	if err != nil {
		t.Fatal(err)
	}
	disk.reboot(testDiskCutAll)
	segmentPath := networkFilePath(testNetworkId, networkLogPath(1))
	// only the last of the four syncs is not vouched for by a later record
	run.durable -= 1
	failedCount := 0
	for i := range disk.files[segmentPath].content {
		damaged := disk.clone()
		damaged.files[segmentPath].content[i] ^= 0x10
		damaged.reboot(testDiskCutNone)
		instance := newInstanceOn(t, damaged, keyStore)
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		damagedStores := networkLogTestStores(t, instance)
		_, err := damagedStores["one"].List("")
		if errors.Is(err, ErrSidecarStoreFailed) {
			failedCount += 1
			continue
		}
		if _, err := checkNetworkLogTestState(damagedStores, run); err != nil {
			t.Fatalf("byte %d damaged: %v", i, err)
		}
	}
	if failedCount == 0 {
		t.Fatal("no damage was refused")
	}
}

// Writers that wait together share a sync: every append made while one runs is covered by the next, whatever their
// number (D-MANY-1).
func TestNetworkLogWritersShareASync(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	store := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"]
	if err := networkLogTestBatch(map[string]SidecarStore{"one": store}, map[string]string{"one/first": "1"}).Commit(); err != nil {
		t.Fatal(err)
	}
	syncing, release := make(chan struct{}), make(chan struct{})
	disk.stateLock.Lock()
	disk.onAppendSync = sync.OnceFunc(func() {
		close(syncing)
		<-release
	})
	disk.stateLock.Unlock()
	before := disk.syncCount()

	const writerCount = 200
	appendBatch := func(i int) *SidecarStoreCommit {
		batch := NewSidecarStoreBatch(store)
		batch.Put(store, fmt.Sprintf("w%03d", i), []byte("held"))
		commit, err := batch.Append()
		if err != nil {
			t.Error(err)
			return &SidecarStoreCommit{}
		}
		return commit
	}
	var waits sync.WaitGroup
	waits.Go(func() {
		if err := appendBatch(0).Wait(); err != nil {
			t.Error(err)
		}
	})
	<-syncing
	var appends sync.WaitGroup
	appends.Add(writerCount - 1)
	for i := 1; i < writerCount; i += 1 {
		waits.Go(func() {
			commit := appendBatch(i)
			appends.Done()
			if err := commit.Wait(); err != nil {
				t.Error(err)
			}
		})
	}
	appends.Wait()
	close(release)
	waits.Wait()
	if got := disk.syncCount() - before; got != 2 {
		t.Errorf("%d writers made %d syncs, want 2", writerCount, got)
	}

	disk.reboot(testDiskCutAll)
	entries, err := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"].List("w")
	if err != nil || len(entries) != writerCount {
		t.Fatalf("%d of %d writers' files are there: %v", len(entries), writerCount, err)
	}
}

// Many writers at once, checkpoints under way beneath them, and the power cut at one step after another: each writer's
// file holds a value it appended, at or past the last it was told durable, whatever order they ran in.
func TestNetworkLogConcurrentWritersSurviveACut(t *testing.T) {
	enrolled, keyStore := newNetworkLogTestDisk(t)
	const writerCount, valueCount = 16, 12
	run := func(disk *testDisk) []int {
		instance := openNetworkLogTestInstance(t, disk, keyStore)
		instance.settings.LogCheckpointByteCount = 4 * 1024
		instance.Lock()
		if err := instance.Unlock(nil); err != nil {
			return make([]int, writerCount)
		}
		store := networkLogTestStores(t, instance)["one"]
		durables := make([]int, writerCount)
		var writers sync.WaitGroup
		for i := range durables {
			writers.Go(func() {
				for value := 1; value <= valueCount; value += 1 {
					batch := NewSidecarStoreBatch(store)
					batch.Put(store, fmt.Sprint(i), []byte(fmt.Sprint(value)))
					if value%4 == 0 {
						batch.Remove(store, fmt.Sprintf("side/%d", i))
					} else {
						batch.Put(store, fmt.Sprintf("side/%d", i), []byte(fmt.Sprint(value)))
					}
					if batch.Commit() != nil {
						return
					}
					durables[i] = value
				}
			})
		}
		writers.Wait()
		instance.Lock()
		return durables
	}
	whole := enrolled.clone()
	run(whole)
	for dieAt := 20; dieAt < whole.steps; dieAt += max(whole.steps/24, 1) {
		disk := enrolled.clone()
		disk.dieAt = dieAt
		durables := run(disk)
		for _, cut := range testDiskCuts {
			restarted := disk.clone()
			restarted.reboot(cut)
			state, err := readNetworkLogTestState(networkLogTestStores(t, openNetworkLogTestInstance(t, restarted, keyStore)))
			if err != nil {
				t.Fatalf("died at step %d, cut %d: %v", dieAt, cut, err)
			}
			for i, durable := range durables {
				value := 0
				fmt.Sscan(state[fmt.Sprintf("one/%d", i)], &value)
				side := fmt.Sprint(value)
				if value%4 == 0 {
					side = ""
				}
				if value < durable || durable+1 < value || state[fmt.Sprintf("one/side/%d", i)] != side {
					t.Fatalf("died at step %d, cut %d: writer %d reads %d beside %q, told %d", dieAt, cut, i, value,
						state[fmt.Sprintf("one/side/%d", i)], durable)
				}
			}
		}
	}
}

// A store's own readers see a batch from its append on, and a batch begun before a failed sync does not go in.
func TestNetworkLogReadsAndEpoch(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	stores := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))
	if _, err := networkLogTestBatch(stores, map[string]string{"one/a": "a1"}).Append(); err != nil {
		t.Fatal(err)
	}
	state, err := readNetworkLogTestState(stores)
	if err != nil || !maps.Equal(state, map[string]string{"one/a": "a1"}) {
		t.Fatalf("an appended batch reads %v, %v", state, err)
	}

	epoch := SidecarStoreEpoch(stores["one"])
	begun := networkLogTestBatch(stores, map[string]string{"one/a": "a3"})
	failed, err := networkLogTestBatch(stores, map[string]string{"one/a": "a2"}).Append()
	if err != nil {
		t.Fatal(err)
	}
	disk.stateLock.Lock()
	disk.faultAt = disk.steps + 1
	disk.stateLock.Unlock()
	if err := failed.Wait(); !errors.Is(err, ErrSidecarStoreFailed) || errors.Is(err, ErrSidecarStoreUncertain) {
		t.Fatalf("a batch whose sync failed, and was then cut, waits to %v", err)
	}
	if err := failed.Wait(); err == nil {
		t.Error("a failed batch's second Wait answers nil")
	}
	if SidecarStoreEpoch(stores["one"]) == epoch {
		t.Error("a failed sync left the epoch")
	}
	if _, err := begun.Append(); !errors.Is(err, ErrSidecarStoreBatchStale) {
		t.Errorf("a batch begun before the failed sync answers %v", err)
	}
	state, err = readNetworkLogTestState(stores)
	if err != nil || !maps.Equal(state, map[string]string{"one/a": "a1"}) {
		t.Fatalf("after a failed sync the store holds %v, %v", state, err)
	}
}

// A batch keeps its own copy: a caller that clears its content once it is durable, or before, changes no file, though
// the file is written by another call later.
func TestStoreBatchKeepsItsOwnContent(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	stores := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))
	opened, err := stores["one"].(*sealedStore).openKeychain()
	if err != nil {
		t.Fatal(err)
	}
	// another call is writing files, so this batch's Wait leaves its file to it
	opened.log.writeLock.Lock()
	content := []byte("held")
	batch := NewSidecarStoreBatch(stores["one"])
	batch.Put(stores["one"], "a", content)
	clear(content)
	commit, err := batch.Append()
	if err == nil {
		err = commit.Wait()
	}
	opened.log.writeLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	state, err := readNetworkLogTestState(stores)
	if err != nil || !maps.Equal(state, map[string]string{"one/a": "held"}) {
		t.Fatalf("the store holds %q, %v", state, err)
	}
	if !SidecarStoreIsAtomic(stores["one"]) || SidecarStoreIsAtomic(openNetworkLogTestInstance(t, NewSidecarMemoryBackend(), newFakeKeyStore()).Store(&testNetworkId)) {
		t.Error("a store says wrongly whether its batches are whole")
	}
}

// An append whose write fails says it may be there after a restart until a checkpoint cuts it off.
func TestNetworkLogFailedAppendIsUncertain(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	stores := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))
	if err := networkLogTestBatch(stores, map[string]string{"one/a": "a1"}).Commit(); err != nil {
		t.Fatal(err)
	}
	disk.stateLock.Lock()
	disk.faultAt, disk.faultAppliesFirst = disk.steps+1, true
	disk.stateLock.Unlock()
	if _, err := networkLogTestBatch(stores, map[string]string{"one/a": "a2"}).Append(); !errors.Is(err, ErrSidecarStoreUncertain) {
		t.Fatalf("a failed append answers %v", err)
	}
	if err := CheckpointSidecarStore(stores["one"]); err != nil {
		t.Fatal(err)
	}
	disk.reboot(testDiskCutNone)
	state, err := readNetworkLogTestState(networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore)))
	if err != nil || !maps.Equal(state, map[string]string{"one/a": "a1"}) {
		t.Fatalf("after the checkpoint the store holds %q, %v", state, err)
	}
}

// A checkpoint syncs what was appended before it with appends going on, so no writer waits behind that sync with its own
// locks held, and what comes during it is as durable as the rest.
func TestNetworkLogCheckpointLetsAppendsGoOn(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	store := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"]
	opened, err := store.(*sealedStore).openKeychain()
	if err != nil {
		t.Fatal(err)
	}
	commits := []*SidecarStoreCommit{}
	appendOne := func(name string) {
		batch := NewSidecarStoreBatch(store)
		batch.Put(store, name, []byte("held"))
		commit, err := batch.Append()
		if err != nil {
			t.Error(err)
			return
		}
		commits = append(commits, commit)
	}
	appendOne("before")
	disk.stateLock.Lock()
	disk.onAppendSync = sync.OnceFunc(func() {
		if !opened.log.appendLock.TryLock() {
			t.Error("a checkpoint's first sync holds appends back")
			return
		}
		opened.log.appendLock.Unlock()
		appendOne("during")
	})
	disk.stateLock.Unlock()
	if err := CheckpointSidecarStore(store); err != nil {
		t.Fatal(err)
	}
	for i, commit := range commits {
		if err := commit.Wait(); err != nil {
			t.Errorf("append %d: %v", i, err)
		}
	}
	disk.reboot(testDiskCutAll)
	entries, err := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"].List("")
	if err != nil || len(entries) != 2 {
		t.Errorf("%d of 2 files are there: %v", len(entries), err)
	}
}

// A checkpoint leaves nothing of what was written or removed before it in the log, which is what an erase asks first.
func TestNetworkLogCheckpointCuts(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	instance := openNetworkLogTestInstance(t, disk, keyStore)
	stores := networkLogTestStores(t, instance)
	for _, content := range []string{"secret", ""} {
		if err := networkLogTestBatch(stores, map[string]string{"one/a": content}).Commit(); err != nil {
			t.Fatal(err)
		}
	}
	prefix := networkFilePath(testNetworkId, networkLogName+"/")
	if entries, _ := disk.List(prefix); len(entries) != 1 {
		t.Fatalf("%d segments before the checkpoint", len(entries))
	}
	if err := CheckpointSidecarStore(stores["two"]); err != nil {
		t.Fatal(err)
	}
	if entries, _ := disk.List(prefix); len(entries) != 0 {
		t.Fatalf("%d segments after the checkpoint", len(entries))
	}
	// nothing to do is nothing done
	before := disk.steps
	if err := CheckpointSidecarStore(stores["two"]); err != nil || disk.steps != before {
		t.Fatalf("an empty checkpoint took %d steps: %v", disk.steps-before, err)
	}
	// nothing outside the log can name a file in it
	if _, err := stores["one"].Directory("x", networkLogClass); !errors.Is(err, ErrSidecarStoreName) {
		t.Errorf("a store takes the log's class: %v", err)
	}
	base, err := instance.Store(&testNetworkId).Directory("", "one")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"log/x", "LOG/x", "log"} {
		if _, err := base.Create(name); !errors.Is(err, ErrSidecarStoreName) {
			t.Errorf("a store makes %s: %v", name, err)
		}
	}
	if err := networkLogTestBatch(stores, map[string]string{"one/a": "again"}).Commit(); err != nil {
		t.Fatal(err)
	}
	entries, err := base.List("")
	if err != nil || slices.ContainsFunc(entries, func(entry SidecarStoreEntry) bool { return isNetworkLogPath(entry.Name) }) {
		t.Errorf("a listing shows the log: %v, %v", entries, err)
	}
}

// The log passes its size bound: one checkpoint in the background, and appends go on.
func TestNetworkLogCheckpointsPastItsBound(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	instance := openNetworkLogTestInstance(t, disk, keyStore)
	instance.settings.LogCheckpointByteCount = 8 * 1024
	instance.Lock()
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	stores := networkLogTestStores(t, instance)
	want := map[string]string{}
	for i := 0; i < 64; i += 1 {
		files := map[string]string{"one/a": strings.Repeat("x", 1024+i), fmt.Sprintf("two/%d", i): "y"}
		if err := networkLogTestBatch(stores, files).Commit(); err != nil {
			t.Fatal(err)
		}
		maps.Copy(want, files)
	}
	// ends the log, and so waits out a checkpoint under way
	instance.Lock()
	disk.stateLock.Lock()
	cutCount := 0
	for _, step := range disk.trace {
		if strings.HasPrefix(step, "remove ") && strings.Contains(step, "/"+networkLogName+"/") {
			cutCount += 1
		}
	}
	disk.stateLock.Unlock()
	if cutCount == 0 {
		t.Fatal("no segment was cut past the bound")
	}
	disk.reboot(testDiskCutAll)
	state, err := readNetworkLogTestState(networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore)))
	if err != nil || !maps.Equal(state, want) {
		t.Fatalf("the stores hold %d files, want %d: %v", len(state), len(want), err)
	}
}

// A rotation leaves nothing of the log under the old root, and the log goes on under the new one.
func TestNetworkLogSurvivesRotation(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	instance := openNetworkLogTestInstance(t, disk, keyStore)
	stores := networkLogTestStores(t, instance)
	if err := networkLogTestBatch(stores, map[string]string{"one/a": "a1", "two/b": "b1"}).Commit(); err != nil {
		t.Fatal(err)
	}
	if err := instance.RotateKeychain(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if err := networkLogTestBatch(stores, map[string]string{"one/a": "a2"}).Commit(); err != nil {
		t.Fatal(err)
	}
	for name, file := range disk.files {
		if !strings.HasPrefix(name, networkDirectoryPath(testNetworkId)+"/") || strings.HasSuffix(name, keychainWrapName) {
			continue
		}
		generation := uint64(0)
		if bytes.HasPrefix(file.content, []byte(networkLogMagic)) {
			generation = uint64(file.content[networkLogHeaderByteCount-1])
		} else if header, err := readSealHeader(bytes.NewReader(file.content)); err == nil {
			generation = header.generation
		}
		if generation != 2 {
			t.Errorf("%s is under root %d", name, generation)
		}
	}
	disk.reboot(testDiskCutAll)
	state, err := readNetworkLogTestState(networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore)))
	if err != nil || !maps.Equal(state, map[string]string{"one/a": "a2", "two/b": "b1"}) {
		t.Fatalf("after a rotation the stores hold %v, %v", state, err)
	}
}

// A lock settles what was appended, and nothing goes in until the unlock.
func TestNetworkLogLocks(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	instance := openNetworkLogTestInstance(t, disk, keyStore)
	stores := networkLogTestStores(t, instance)
	commit, err := networkLogTestBatch(stores, map[string]string{"one/a": "a1"}).Append()
	if err != nil {
		t.Fatal(err)
	}
	instance.Lock()
	if err := commit.Wait(); err != nil {
		t.Errorf("a batch the lock settled waits to %v", err)
	}
	if _, err := networkLogTestBatch(stores, map[string]string{"one/a": "a2"}).Append(); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Errorf("a locked network appends: %v", err)
	}
	if err := CheckpointSidecarStore(stores["one"]); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Errorf("a locked network checkpoints: %v", err)
	}
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	state, err := readNetworkLogTestState(stores)
	if err != nil || !maps.Equal(state, map[string]string{"one/a": "a1"}) {
		t.Fatalf("after a lock the stores hold %v, %v", state, err)
	}
}

// A store that keeps no log takes a batch file by file, each durable, and a batch over no one network goes nowhere.
func TestStoreBatchWithoutALog(t *testing.T) {
	instance := openNetworkLogTestInstance(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	stores := networkLogTestStores(t, instance)
	run, err := runNetworkLogTest(stores, networkLogTestSteps())
	if err != nil {
		t.Fatal(err)
	}
	if held, err := checkNetworkLogTestState(stores, run); err != nil || held != len(run.states)-1 {
		t.Fatalf("the stores hold state %d of %d: %v", held, len(run.states)-1, err)
	}
	batch := NewSidecarStoreBatch(stores["one"])
	batch.Put(scratchStoreOf(stores["one"]), "x", []byte("x"))
	if _, err := batch.Append(); !errors.Is(err, errSidecarStoreBatchStores) {
		t.Errorf("a batch takes a scratch file: %v", err)
	}
	batch = NewSidecarStoreBatch(stores["one"])
	batch.Put(stores["one"], "../x", []byte("x"))
	if _, err := batch.Append(); !errors.Is(err, ErrSidecarStoreName) {
		t.Errorf("a batch takes a name no store does: %v", err)
	}
	if commit, err := NewSidecarStoreBatch(stores["one"]).Append(); err != nil || commit.Wait() != nil {
		t.Errorf("an empty batch answers %v", err)
	}
}

// The real file system, killed at every step: what was written stays, as a killed process's writes do, and every step
// after the kill does nothing.
func TestNetworkLogOnDiskSurvivesAKillAtEveryStep(t *testing.T) {
	keyStore := newFakeKeyStore()
	run := func(directory string, killAt int) (*networkLogTestRun, *killedOsBackend, error) {
		backend, err := NewSidecarOsBackend(directory)
		if err != nil {
			t.Fatal(err)
		}
		openNetworkLogTestInstance(t, backend, keyStore).Close()
		killed := &killedOsBackend{osStoreBackend: backend.(*osStoreBackend)}
		stores := networkLogTestStores(t, openNetworkLogTestInstance(t, killed, keyStore))
		killed.arm(killAt)
		ran, err := runNetworkLogTest(stores, networkLogTestSteps())
		return ran, killed, err
	}
	whole, killed, err := run(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	stepCount := killed.stepCount()
	if stepCount == 0 || len(whole.states) == 0 {
		t.Fatal("the workload took no step")
	}
	root := t.TempDir()
	for killAt := 1; killAt <= stepCount; killAt += 1 {
		directory := filepath.Join(root, fmt.Sprint(killAt))
		ran, killed, _ := run(directory, killAt)
		if killed.stepCount() < killAt {
			t.Fatalf("step %d of %d never came", killAt, stepCount)
		}
		backend, err := NewSidecarOsBackend(directory)
		if err != nil {
			t.Fatal(err)
		}
		stores := networkLogTestStores(t, openNetworkLogTestInstance(t, backend, keyStore))
		if _, err := checkNetworkLogTestState(stores, ran); err != nil {
			t.Fatalf("killed at step %d: %v", killAt, err)
		}
	}
}

// The file system's backend, whose steps stop at one a test names.
type killedOsBackend struct {
	*osStoreBackend
	stateLock sync.Mutex
	steps     int
	killAt    int
}

// Counts from here, dying at killAt where it is not zero.
func (self *killedOsBackend) arm(killAt int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.steps, self.killAt = 0, killAt
}

// The steps taken since.
func (self *killedOsBackend) stepCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.steps
}

// Takes a step, unless the process is dead.
func (self *killedOsBackend) step() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.killAt != 0 && self.killAt <= self.steps+1 {
		self.steps = self.killAt
		return errKilled
	}
	self.steps += 1
	return nil
}

func (self *killedOsBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.osStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &killedOsFile{SidecarStoreBackendFile: file, backend: self}, nil
}

func (self *killedOsBackend) SyncDirectory(path string) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.SyncDirectory(path)
}

func (self *killedOsBackend) Remove(path string) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.Remove(path)
}

func (self *killedOsBackend) RemoveDirectory(path string) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.RemoveDirectory(path)
}

func (self *killedOsBackend) WriteUnsynced(path string, content []byte) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.WriteUnsynced(path, content)
}

func (self *killedOsBackend) SyncFiles(paths []string) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.SyncFiles(paths)
}

func (self *killedOsBackend) OpenAppend(path string) (SidecarStoreBackendAppendFile, bool, error) {
	if err := self.step(); err != nil {
		return nil, false, err
	}
	file, created, err := self.osStoreBackend.OpenAppend(path)
	if err != nil {
		return nil, false, err
	}
	return &killedOsAppendFile{SidecarStoreBackendAppendFile: file, backend: self}, created, nil
}

// A temp file of a process that may be dead.
type killedOsFile struct {
	SidecarStoreBackendFile
	backend *killedOsBackend
}

func (self *killedOsFile) Sync() error {
	return errors.Join(self.backend.step(), self.SidecarStoreBackendFile.Sync())
}

func (self *killedOsFile) Rename(path string) error {
	if err := self.backend.step(); err != nil {
		return err
	}
	return self.SidecarStoreBackendFile.Rename(path)
}

// An appender of a process that may be dead, whose last write lands in half.
type killedOsAppendFile struct {
	SidecarStoreBackendAppendFile
	backend *killedOsBackend
}

func (self *killedOsAppendFile) Write(p []byte) (int, error) {
	before := self.backend.stepCount()
	if err := self.backend.step(); err != nil {
		if before < self.backend.stepCount() {
			self.SidecarStoreBackendAppendFile.Write(p[:len(p)/2])
		}
		return 0, err
	}
	return self.SidecarStoreBackendAppendFile.Write(p)
}

func (self *killedOsAppendFile) Truncate(byteCount int64) error {
	if err := self.backend.step(); err != nil {
		return err
	}
	return self.SidecarStoreBackendAppendFile.Truncate(byteCount)
}

func (self *killedOsAppendFile) Sync() error {
	if err := self.backend.step(); err != nil {
		return err
	}
	return self.SidecarStoreBackendAppendFile.Sync()
}

// Any bytes at all as a segment: read whole, refused, or taken for a tail, and never more than what was appended.
func FuzzNetworkLogSegment(f *testing.F) {
	disk, keyStore := newTestDisk(), newFakeKeyStore()
	instance, err := newSidecarInstance(f.Context(), &SidecarInstanceArgs{Backend: disk, KeyStore: keyStore,
		Settings: cheapKeychainSettings()}, newTestClock().now, newTestClock().after, bytes.NewReader(make([]byte, 1024*1024)))
	if err != nil {
		f.Fatal(err)
	}
	if err := instance.Unlock(nil); err != nil {
		f.Fatal(err)
	}
	opened, err := instance.createKeychain(testNetworkId)
	if err != nil {
		f.Fatal(err)
	}
	for range 3 {
		// the log's own from here: it clears the content once the file is written
		ops := []networkLogOp{{class: "one", path: "one/a", content: []byte("a1")}, {path: "one/b", isRemove: true}}
		batch, err := opened.log.append(ops, instance.storeEpoch.Load())
		if err != nil {
			f.Fatal(err)
		}
		if err := opened.log.wait(batch); err != nil {
			f.Fatal(err)
		}
	}
	segment := disk.files[networkFilePath(testNetworkId, networkLogPath(1))].content
	f.Add(segment)
	f.Add(segment[:len(segment)/2])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, encoded []byte) {
		content, err := opened.log.readSegment(1, encoded)
		if err != nil {
			if !errors.Is(err, ErrSidecarStoreFailed) {
				t.Fatal(err)
			}
			return
		}
		if 3 < len(content.opGroups) || int64(len(encoded)) < content.byteCount {
			t.Fatalf("%d batches in %d of %d bytes", len(content.opGroups), content.byteCount, len(encoded))
		}
		for _, group := range content.opGroups {
			if len(group) != 2 || string(group[0].content) != "a1" || !group[1].isRemove {
				t.Fatalf("a batch nobody appended: %v", group)
			}
		}
		decoded, err := decodeNetworkLogOps(encoded)
		if err == nil {
			if again, err := encodeNetworkLogOps(decoded); err != nil || !bytes.Equal(again, encoded) {
				t.Fatalf("a batch reads back as another: %v", err)
			}
		}
	})
}
