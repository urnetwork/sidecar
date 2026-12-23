// A document kept as a whole and its changes, and the mark that keeps an older version from a state directory it would
// read short (DESIGN-COMPUTE §53.2; state_document.go).

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A document whose content is the lines it was given, one a change.
type testLinesDocument struct {
	t        *testing.T
	store    SidecarStore
	document *storeDocument
	lines    []string
}

// Reads the document as its owner would at a start.
func openTestLinesDocument(t *testing.T, store SidecarStore) *testLinesDocument {
	t.Helper()
	entries, err := store.List("lines")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	self := &testLinesDocument{t: t, store: store}
	self.document, err = openStoreDocument(store, "lines", names, 0, func(content []byte, isChange bool) error {
		self.lines = append(self.lines, strings.Fields(string(content))...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return self
}

// Adds a line, waiting for it.
func (self *testLinesDocument) add(line string) {
	self.t.Helper()
	batch := NewSidecarStoreBatch(self.store)
	self.lines = append(self.lines, line)
	next, err := self.document.put(batch, self.store, []byte(line+"\n"), func() ([]byte, error) { return self.whole(), nil })
	if err != nil {
		self.t.Fatal(err)
	}
	if err := batch.Commit(); err != nil {
		self.t.Fatal(err)
	}
	self.document = next
	keepStoreDocumentFold(self.store, next, self.fold)
}

func (self *testLinesDocument) whole() []byte {
	return []byte(strings.Join(self.lines, "\n") + "\n")
}

func (self *testLinesDocument) fold() error {
	batch := NewSidecarStoreBatch(self.store)
	self.document = self.document.putWhole(batch, self.store, self.whole())
	return batch.Commit()
}

// The names the store holds of the document.
func (self *testLinesDocument) fileCount() int {
	self.t.Helper()
	entries, err := self.store.List("lines")
	if err != nil {
		self.t.Fatal(err)
	}
	return len(entries)
}

// Changes go beside the whole and are read back in order, through a cut; past the bounds the next one writes the whole
// again and takes them out.
func TestStoreDocumentKeepsItsChanges(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	instance := openNetworkLogTestInstance(t, disk, keyStore)
	instance.settings.DocumentChangeCount = 4
	document := openTestLinesDocument(t, networkLogTestStores(t, instance)["one"])
	want := []string{}
	for i := range 12 {
		line := fmt.Sprintf("line%02d", i)
		want = append(want, line)
		document.add(line)
		// the whole, then up to four changes, then the whole again
		if count := document.fileCount(); count != 1+i%5 {
			t.Errorf("after %d lines there are %d files", i+1, count)
		}
	}
	disk.reboot(testDiskCutAll)
	reopened := openTestLinesDocument(t, networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"])
	if !slices.Equal(reopened.lines, want) {
		t.Errorf("read back %q", reopened.lines)
	}
}

// A whole written by one who knows no changes is the document: the changes of the whole before it say nothing to it,
// and those made next do.
func TestStoreDocumentPassesOverChangesOfAnotherWhole(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	store := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"]
	document := openTestLinesDocument(t, store)
	document.add("first")
	document.add("dropped")
	writeStoreFile(t, store, "lines", []byte("other\n"))
	document = openTestLinesDocument(t, store)
	if want := []string{"other"}; !slices.Equal(document.lines, want) {
		t.Fatalf("read %q, want %q", document.lines, want)
	}
	document.add("next")
	if got, want := openTestLinesDocument(t, store).lines, []string{"other", "next"}; !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
}

// Only a store that keeps a batch whole keeps changes: any other has the whole written each time.
func TestStoreDocumentIsWholeWithoutALog(t *testing.T) {
	world := enrolledCrashWorld(t)
	instance := newInstanceOn(t, &crashBackend{world: world}, world.keyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	document := openTestLinesDocument(t, storeOf(t, instance, testNetworkId, "record"))
	for i := range 3 {
		document.add(fmt.Sprint(i))
	}
	if count := document.fileCount(); count != 1 {
		t.Errorf("%d files", count)
	}
}

// sidecar.json as the disk has it: its version, and whether a version that knows no log would take it.
func readTestStateVersion(t *testing.T, disk *testDisk) (int, bool) {
	t.Helper()
	disk.stateLock.Lock()
	content := bytes.Clone(disk.files["sidecar.json"].content)
	disk.stateLock.Unlock()
	document := struct {
		Version int `json:"version"`
	}{}
	if err := json.Unmarshal(content, &document); err != nil {
		t.Fatal(err)
	}
	return document.Version, document.Version == stateJsonVersion && !bytes.Contains(content, []byte("logged_network_ids"))
}

// Before a network's first append its state is at a version an older release refuses, whatever a cut leaves. An orderly
// close writes every document whole, cuts the log and puts the version back, so the older release reads all of it; a
// kill leaves the mark for the next start's close to take.
func TestStateVersionMarksALogUntilTheClose(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	if _, isOld := readTestStateVersion(t, disk); !isOld {
		t.Fatal("a state with no log is not the older release's")
	}
	enrolled := disk.clone()

	work := func(disk *testDisk) *SidecarInstance {
		instance := openNetworkLogTestInstance(t, disk, keyStore)
		document := openTestLinesDocument(t, networkLogTestStores(t, instance)["one"])
		document.add("one")
		document.add("two")
		return instance
	}
	checkOld := func(name string, disk *testDisk) {
		t.Helper()
		if version, isOld := readTestStateVersion(t, disk); !isOld {
			t.Errorf("%s: sidecar.json is at version %d", name, version)
		}
		disk.stateLock.Lock()
		defer disk.stateLock.Unlock()
		for path := range disk.files {
			if strings.Contains(path, "/log/") || strings.Contains(path, "lines.") {
				t.Errorf("%s: %s is there, which an older release does not read", name, path)
			}
		}
	}

	closed := work(disk)
	if version, isOld := readTestStateVersion(t, disk); isOld || version != stateJsonLoggedVersion {
		t.Errorf("with a log, sidecar.json is at version %d", version)
	}
	killed := disk.clone()
	closed.Close()
	disk.reboot(testDiskCutAll)
	checkOld("closed in order", disk)
	if got := openTestLinesDocument(t, networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"]).lines; !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("after the close: %q", got)
	}

	for _, cut := range testDiskCuts {
		disk := killed.clone()
		disk.reboot(cut)
		if _, isOld := readTestStateVersion(t, disk); isOld {
			t.Errorf("cut %d: the mark is gone with the log still there", cut)
		}
		instance := openNetworkLogTestInstance(t, disk, keyStore)
		if got := openTestLinesDocument(t, networkLogTestStores(t, instance)["one"]).lines; !slices.Equal(got, []string{"one", "two"}) {
			t.Errorf("cut %d: %q", cut, got)
		}
	}

	// the mark is durable before the first append, whichever step the machine dies at
	whole := enrolled.clone()
	work(whole)
	for dieAt := 1; dieAt <= whole.steps; dieAt += 1 {
		disk := enrolled.clone()
		store := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"]
		disk.dieAt = disk.steps + dieAt
		batch := NewSidecarStoreBatch(store)
		batch.Put(store, "a", []byte("a"))
		// what matters is what it left, whether or not it took
		_ = batch.Commit()
		for _, cut := range []testDiskCut{testDiskCutAll, testDiskCutNone} {
			restarted := disk.clone()
			restarted.reboot(cut)
			_, isOld := readTestStateVersion(t, restarted)
			for path, file := range restarted.files {
				if isOld && strings.Contains(path, "/log/") && len(file.content) != 0 {
					t.Fatalf("died at step %d, cut %d: %s holds %d bytes under a version an older release takes", dieAt, cut, path, len(file.content))
				}
			}
		}
	}
}

// A state directory of before the log opens with no step of anyone's, and its files are what the log goes on from.
func TestStateOfBeforeTheLogOpens(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	// what an older release leaves: files written by a store's own writes, and no log
	store := networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"]
	writeStoreFile(t, store, "a", []byte("of before"))
	writeStoreFile(t, store, "lines", []byte("first\n"))
	disk.reboot(testDiskCutNone)
	if _, isOld := readTestStateVersion(t, disk); !isOld {
		t.Fatal("a store's own writes made a log")
	}
	store = networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"]
	document := openTestLinesDocument(t, store)
	document.add("second")
	disk.reboot(testDiskCutAll)
	store = networkLogTestStores(t, openNetworkLogTestInstance(t, disk, keyStore))["one"]
	if got := openTestLinesDocument(t, store).lines; !slices.Equal(got, []string{"first", "second"}) {
		t.Errorf("read %q", got)
	}
	if content, err := readStoreDocumentFile(store, "a", 0); err != nil || string(content) != "of before" {
		t.Errorf("a file of before: %q, %v", content, err)
	}
}
