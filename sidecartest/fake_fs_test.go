package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

func openFakeFsRoot(t *testing.T, storageFs sidecar.StorageFs) sidecar.StorageRoot {
	t.Helper()
	root, err := storageFs.OpenStorageRoot("network")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// A new file holding content, synced or not.
func writeFakeFsFile(t *testing.T, root sidecar.StorageRoot, name string, content string, isSynced bool) {
	t.Helper()
	file, err := root.CreateFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte(content), 0); err != nil {
		t.Fatal(err)
	}
	if isSynced {
		if err := file.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func wantFakeFsFiles(t *testing.T, disk *FakeFs, fileContents map[string]string) {
	t.Helper()
	files := disk.Files("network")
	if len(files) != len(fileContents) {
		t.Fatalf("files %q, want %q", files, fileContents)
	}
	byteCount := int64(0)
	for file, want := range fileContents {
		content, ok := disk.Content("network/" + file)
		if !ok || string(content) != want {
			t.Fatalf("%s holds %q, %t, want %q", file, content, ok, want)
		}
		byteCount += int64(len(content))
	}
	if disk.ByteCount() != byteCount {
		t.Fatalf("the disk counts %d bytes of %d", disk.ByteCount(), byteCount)
	}
}

// Bytes are durable by their file's sync and a name by its directory's, neither by the other's; a process sees both
// before either.
func TestFakeFsPowerLossDropsWhatNoSyncCovered(t *testing.T) {
	disk := NewFakeFs(nil, nil)
	root := openFakeFsRoot(t, disk)
	writeFakeFsFile(t, root, "both", "both", true)
	writeFakeFsFile(t, root, "name", "name", false)
	if err := root.SyncDirectory("."); err != nil {
		t.Fatal(err)
	}
	writeFakeFsFile(t, root, "bytes", "bytes", true)
	writeFakeFsFile(t, root, "neither", "neither", false)
	file, err := root.OpenFile("both")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("a file open to read took a write")
	}
	wantFakeFsFiles(t, disk, map[string]string{"both": "both", "name": "name", "bytes": "bytes", "neither": "neither"})
	wantFakeFsFiles(t, disk.Durable(), map[string]string{"both": "both", "name": ""})
	// asking what is durable changed nothing
	wantFakeFsFiles(t, disk, map[string]string{"both": "both", "name": "name", "bytes": "bytes", "neither": "neither"})
	disk.PowerLoss()
	wantFakeFsFiles(t, disk, map[string]string{"both": "both", "name": ""})
}

// A disk that writes names early keeps each name, and an unsynced file's comes back empty.
func TestFakeFsPowerLossKeepsUnsyncedNames(t *testing.T) {
	disk := NewFakeFs(nil, &FakeFsSettings{KeepUnsyncedNames: true})
	root := openFakeFsRoot(t, disk)
	writeFakeFsFile(t, root, "bytes", "bytes", true)
	writeFakeFsFile(t, root, "neither", "neither", false)
	wantFakeFsFiles(t, disk.Durable(), map[string]string{"bytes": "bytes", "neither": ""})
	if err := root.Rename("bytes", "neither"); err != nil {
		t.Fatal(err)
	}
	disk.PowerLoss()
	wantFakeFsFiles(t, disk, map[string]string{"neither": "bytes"})
}

// A rename moves a name at once for every process, and durably once each directory it touched is synced: between the
// two, a power cut may bring back the old name, the new one, or both for one file.
func TestFakeFsRenameIsDurableByItsDirectories(t *testing.T) {
	newDisk := func() (*FakeFs, sidecar.StorageRoot) {
		disk := NewFakeFs(nil, nil)
		root := openFakeFsRoot(t, disk)
		for _, directory := range []string{"from", "to"} {
			if err := root.MakeDirectory(directory); err != nil {
				t.Fatal(err)
			}
		}
		if err := root.SyncDirectory("."); err != nil {
			t.Fatal(err)
		}
		writeFakeFsFile(t, root, "from/a", "new", true)
		writeFakeFsFile(t, root, "to/a", "old", true)
		for _, directory := range []string{"from", "to"} {
			if err := root.SyncDirectory(directory); err != nil {
				t.Fatal(err)
			}
		}
		if err := root.Rename("from/a", "to/a"); err != nil {
			t.Fatal(err)
		}
		wantFakeFsFiles(t, disk, map[string]string{"to/a": "new"})
		return disk, root
	}
	disk, _ := newDisk()
	disk.PowerLoss()
	wantFakeFsFiles(t, disk, map[string]string{"from/a": "new", "to/a": "old"})

	disk, root := newDisk()
	if err := root.SyncDirectory("to"); err != nil {
		t.Fatal(err)
	}
	disk.PowerLoss()
	// one file under two names, counted once
	for _, name := range []string{"network/from/a", "network/to/a"} {
		if content, ok := disk.Content(name); !ok || string(content) != "new" {
			t.Fatalf("%s holds %q, %t", name, content, ok)
		}
	}
	if disk.ByteCount() != 3 {
		t.Fatalf("the disk counts %d bytes", disk.ByteCount())
	}

	disk, root = newDisk()
	for _, directory := range []string{"from", "to"} {
		if err := root.SyncDirectory(directory); err != nil {
			t.Fatal(err)
		}
	}
	disk.PowerLoss()
	wantFakeFsFiles(t, disk, map[string]string{"to/a": "new"})
}

// A removed name, and a removed directory, come back with a power cut until the directory above is synced, the directory
// with what its own last sync left in it.
func TestFakeFsRemoveIsDurableByItsDirectory(t *testing.T) {
	disk := NewFakeFs(nil, nil)
	root := openFakeFsRoot(t, disk)
	if err := root.MakeDirectory("d"); err != nil {
		t.Fatal(err)
	}
	if err := root.SyncDirectory("."); err != nil {
		t.Fatal(err)
	}
	writeFakeFsFile(t, root, "d/a", "a", true)
	if err := root.RemoveDirectory("d"); err == nil {
		t.Fatal("a directory that holds a file was removed")
	}
	if err := root.RemoveDirectory("d/a"); err == nil {
		t.Fatal("a file was removed as a directory")
	}
	if err := root.Remove("d"); err == nil {
		t.Fatal("a directory was removed as a file")
	}
	if err := root.SyncDirectory("d"); err != nil {
		t.Fatal(err)
	}
	if err := root.Remove("d/a"); err != nil {
		t.Fatal(err)
	}
	wantFakeFsFiles(t, disk.Durable(), map[string]string{"d/a": "a"})
	if err := root.RemoveDirectory("d"); err != nil {
		t.Fatal(err)
	}
	wantFakeFsFiles(t, disk.Durable(), map[string]string{"d/a": "a"})
	if err := root.SyncDirectory("d"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a sync of a directory that is gone: %v", err)
	}
	if err := root.SyncDirectory("."); err != nil {
		t.Fatal(err)
	}
	wantFakeFsFiles(t, disk.Durable(), map[string]string{})
}

// What a store asks of a name: absent, taken, a directory, a size.
func TestFakeFsNames(t *testing.T) {
	disk := NewFakeFs(nil, nil)
	root := openFakeFsRoot(t, disk)
	for _, name := range []string{"a", "d/a"} {
		if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("lstat of %s: %v", name, err)
		}
		if _, err := root.OpenFile(name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("open of %s: %v", name, err)
		}
		if err := root.Remove(name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("remove of %s: %v", name, err)
		}
	}
	if _, err := root.CreateFile("d/a"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("create under no directory: %v", err)
	}
	if err := root.MakeDirectory("d"); err != nil {
		t.Fatal(err)
	}
	if err := root.MakeDirectory("d"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("a directory made twice: %v", err)
	}
	writeFakeFsFile(t, root, "d/a", "four", false)
	if _, err := root.CreateFile("d/a"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("a file made twice: %v", err)
	}
	info, err := root.Lstat("d/a")
	if err != nil || info.Kind != sidecar.StorageFileRegular || info.ByteCount != 4 {
		t.Fatalf("lstat %+v, %v", info, err)
	}
	if info, err := root.Lstat("d"); err != nil || info.Kind != sidecar.StorageFileDirectory {
		t.Fatalf("lstat %+v, %v", info, err)
	}
	if _, err := root.Lstat("d/a/b"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("lstat under a file: %v", err)
	}
	directory, err := root.OpenDirectory("d")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := directory.Next(10)
	if err != nil || len(entries) != 1 || entries[0].Name != "a" || entries[0].Kind != sidecar.StorageFileRegular {
		t.Fatalf("names %v, %v", entries, err)
	}
	if _, err := directory.Next(10); err != io.EOF {
		t.Fatalf("after the last name: %v", err)
	}
	if _, err := root.OpenDirectory("d/a"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file opened as a directory: %v", err)
	}
	for _, name := range []string{"", ".", "..", "a/b"} {
		if _, err := disk.OpenStorageRoot(name); err == nil {
			t.Errorf("store directory %q opened", name)
		}
	}
}

// A killed process's lock goes and its calls fail, what it wrote staying; a power cut ends every process.
func TestFakeFsProcesses(t *testing.T) {
	disk := NewFakeFs(nil, nil)
	first := disk.Process(t.Context())
	second := disk.Process(t.Context())
	firstRoot := openFakeFsRoot(t, first)
	secondRoot := openFakeFsRoot(t, second)
	lock, err := firstRoot.Lock("lock")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := firstRoot.Lock("lock"); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Fatalf("a second lock in one process: %v", err)
	}
	if _, err := secondRoot.Lock("lock"); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Fatalf("a lock beside another's: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if lock, err = firstRoot.Lock("lock"); err != nil {
		t.Fatal(err)
	}
	writeFakeFsFile(t, firstRoot, "unsynced", "bytes", false)
	open, err := firstRoot.CreateFile("open")
	if err != nil {
		t.Fatal(err)
	}
	first.Kill()
	if !first.Dead() || second.Dead() {
		t.Fatal("the wrong process is dead")
	}
	// the dead process's close lets go of nothing that is now another's
	secondLock, err := secondRoot.Lock("lock")
	if err != nil {
		t.Fatal(err)
	}
	lock.Close()
	if _, err := openFakeFsRoot(t, disk.Process(t.Context())).Lock("lock"); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Fatalf("a lock a dead process closed: %v", err)
	}
	secondLock.Close()
	_, writeErr := open.WriteAt([]byte("x"), 0)
	_, createErr := firstRoot.CreateFile("another")
	_, lstatErr := firstRoot.Lstat("unsynced")
	for what, err := range map[string]error{
		"write": writeErr, "sync": open.Sync(), "create": createErr, "lstat": lstatErr,
		"rename": firstRoot.Rename("unsynced", "renamed"), "remove": firstRoot.Remove("unsynced"),
		"dirsync": firstRoot.SyncDirectory("."), "mkdir": firstRoot.MakeDirectory("d"),
	} {
		if !errors.Is(err, ErrFakeFsDead) {
			t.Errorf("%s by a dead process: %v", what, err)
		}
	}
	wantFakeFsFiles(t, disk, map[string]string{"lock": "", "unsynced": "bytes", "open": ""})
	disk.PowerLoss()
	if !second.Dead() {
		t.Fatal("a process outlived the power")
	}
	if _, err := secondRoot.Lstat("lock"); !errors.Is(err, ErrFakeFsDead) {
		t.Fatalf("a call after a power cut: %v", err)
	}
	wantFakeFsFiles(t, disk, map[string]string{})

	// a process ends with its context
	ctx, cancel := context.WithCancel(t.Context())
	third := disk.Process(ctx)
	thirdRoot := openFakeFsRoot(t, third)
	if _, err := thirdRoot.Lock("lock"); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := thirdRoot.Lstat("lock"); !errors.Is(err, ErrFakeFsDead) {
		t.Fatalf("a call after the context: %v", err)
	}
	if _, err := openFakeFsRoot(t, disk).Lock("lock"); err != nil {
		t.Fatalf("a lock of a process whose context ended: %v", err)
	}
}

// A disk with no room refuses a write and a new file, changes nothing, and takes them once something is removed.
func TestFakeFsDiskFull(t *testing.T) {
	disk := NewFakeFs(nil, &FakeFsSettings{DiskByteCount: 10})
	root := openFakeFsRoot(t, disk)
	writeFakeFsFile(t, root, "a", "six ab", true)
	file, err := root.CreateFile("b")
	if err != nil {
		t.Fatal(err)
	}
	if count, err := file.WriteAt([]byte("five5"), 0); !errors.Is(err, sidecar.ErrStorageDiskFull) || count != 0 {
		t.Fatalf("a write past the disk: %d, %v", count, err)
	}
	if _, err := file.WriteAt([]byte("four"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := root.CreateFile("c"); !errors.Is(err, sidecar.ErrStorageDiskFull) {
		t.Fatalf("a file on a full disk: %v", err)
	}
	space, err := root.DiskSpace()
	if err != nil || space.ByteCount != 10 || space.FreeByteCount != 0 {
		t.Fatalf("space %+v, %v", space, err)
	}
	// what is there may still be written over
	if _, err := file.WriteAt([]byte("FOUR"), 0); err != nil {
		t.Fatal(err)
	}
	if err := root.Remove("a"); err != nil {
		t.Fatal(err)
	}
	writeFakeFsFile(t, root, "c", "six cd", false)
	wantFakeFsFiles(t, disk, map[string]string{"b": "FOUR", "c": "six cd"})
	if space, err := openFakeFsRoot(t, NewFakeFs(nil, nil)).DiskSpace(); err != nil || space.FreeByteCount <= 0 {
		t.Fatalf("an unbounded disk: %+v, %v", space, err)
	}
}

// Runs call on a goroutine of its own, which a crash ends: whether it returned, and what.
func runFakeFsCall(call func() error) (isReturned bool, err error) {
	var wait sync.WaitGroup
	wait.Add(1)
	go func() {
		defer wait.Done()
		err = call()
		isReturned = true
	}()
	wait.Wait()
	return isReturned, err
}

// Each result a plan may give a step, at a write, a sync and a rename.
func TestFakeFsFaults(t *testing.T) {
	for _, c := range []struct {
		result     FaultResult
		isReturned bool
		isApplied  bool
		isDead     bool
	}{
		{result: FailBeforeApply, isReturned: true},
		{result: ApplyThenDrop, isReturned: true, isApplied: true},
		{result: CrashBeforeApply, isDead: true},
		{result: CrashAfterApply, isApplied: true, isDead: true},
	} {
		disk := NewFakeFs(nil, nil)
		process := disk.Process(t.Context())
		root := openFakeFsRoot(t, process)
		writeFakeFsFile(t, root, "a", "a", true)
		if err := root.SyncDirectory("."); err != nil {
			t.Fatal(err)
		}
		if _, err := disk.Faults().Add(&FaultPlan{Op: FaultOpFs, KeyPrefix: "rename/b", ClusterId: "network", Result: c.result}); err != nil {
			t.Fatal(err)
		}
		isReturned, err := runFakeFsCall(func() error { return root.Rename("a", "b") })
		if isReturned != c.isReturned || isReturned && !errors.Is(err, ErrFakeFsIo) {
			t.Errorf("%s: returned %t, %v", c.result, isReturned, err)
		}
		if process.Dead() != c.isDead {
			t.Errorf("%s: dead %t", c.result, process.Dead())
		}
		_, ok := disk.Content("network/b")
		if ok != c.isApplied {
			t.Errorf("%s: applied %t", c.result, ok)
		}
	}

	disk := NewFakeFs(nil, nil)
	process := disk.Process(t.Context())
	other := disk.Process(t.Context())
	root := openFakeFsRoot(t, process)
	writeFakeFsFile(t, root, "durable", "durable", true)
	if err := root.SyncDirectory("."); err != nil {
		t.Fatal(err)
	}
	writeFakeFsFile(t, root, "lost", "lost", true)
	if _, err := disk.Faults().Add(&FaultPlan{Op: FaultOpFs, KeyPrefix: FakeFsSyncDirectory + "/", Result: PowerLoss}); err != nil {
		t.Fatal(err)
	}
	if isReturned, _ := runFakeFsCall(func() error { return root.SyncDirectory(".") }); isReturned {
		t.Error("a call outlived the power")
	}
	if !process.Dead() || !other.Dead() {
		t.Error("a process outlived the power")
	}
	wantFakeFsFiles(t, disk, map[string]string{"durable": "durable"})
	if got := disk.Faults().WriteResults(FaultOpFs); !slices.Contains(got, PowerLoss) {
		t.Errorf("results %v", got)
	}
}

// What no disk can do is refused where a schedule arms it, and a power cut is a disk's alone.
func TestFakeFsRefusesPlansNoDiskCarriesOut(t *testing.T) {
	faults := NewFaultQueue()
	for _, result := range []FaultResult{Precondition, Delay, Held, QuorumLoss, DriveMiss} {
		if _, err := faults.Add(&FaultPlan{Op: FaultOpFs, Result: result}); err == nil {
			t.Errorf("a disk took %s", result)
		}
	}
	for _, op := range []string{FaultOpPut, FaultOpGet, FaultOpList, FaultOpDelete, FaultOpRedis, FaultOpHttp, FaultOpHost} {
		if _, err := faults.Add(&FaultPlan{Op: op, Result: PowerLoss}); err == nil {
			t.Errorf("%s took a power cut", op)
		}
	}
	if _, err := faults.Add(&FaultPlan{Op: FaultOpFs, Result: PowerLoss}); err != nil {
		t.Error(err)
	}
}

// A planted file is on the disk as if it had always been.
func TestFakeFsPlant(t *testing.T) {
	disk := NewFakeFs(nil, nil)
	openFakeFsRoot(t, disk)
	disk.Plant("network/d/e/a", []byte("planted"))
	disk.Plant("network/d/e/a", []byte("again"))
	wantFakeFsFiles(t, disk, map[string]string{"d/e/a": "again"})
	disk.PowerLoss()
	wantFakeFsFiles(t, disk, map[string]string{"d/e/a": "again"})
	if content, ok := disk.Content("network/d"); ok {
		t.Fatalf("a directory's content %q", bytes.ToUpper(content))
	}
}
