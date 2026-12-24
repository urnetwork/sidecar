//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// What a fetch leaves in the device's store as it packs (DESIGN-COMPUTE §52.2's packing row; R-JJ-1, JJ-10): packs built
// by several goroutines, within a budget of memory, joined where a clone wrote many and not written again and again where
// small fetches did, and nothing half written after a full disk, a cancelled command or a killed one.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A store's file system that sees each write to a file beside the packs, a spool's told from a pack's, by several
// goroutines at once, and may fail it.
type gitDiskFileSystem struct {
	GitFileSystem
	createdCount atomic.Int64
	// the bytes of packs and their indexes, and of spools
	packedByteCount  atomic.Int64
	spooledByteCount atomic.Int64
	// the commit-graphs put in place, and their bytes
	graphCount     int
	graphByteCount int64
	// Called before each write of so many bytes; nil lets all through.
	write func(byteCount int) error
}

// See GitFileSystem.
func (self *gitDiskFileSystem) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	file, err := self.GitFileSystem.Create(name, perm, exclusive)
	spool, ok := file.(gitSpoolFile)
	if err != nil || !ok || !strings.HasPrefix(name, "objects/pack/") {
		return file, err
	}
	self.createdCount.Add(1)
	return &gitDiskFile{gitSpoolFile: spool, disk: self}, nil
}

// See GitFileSystem.
func (self *gitDiskFileSystem) Rename(oldName string, newName string) error {
	if newName == "objects/info/commit-graph" {
		info, err := self.GitFileSystem.Lstat(oldName)
		if err != nil {
			return err
		}
		self.graphCount, self.graphByteCount = self.graphCount+1, self.graphByteCount+info.Size()
	}
	return self.GitFileSystem.Rename(oldName, newName)
}

// A file of a gitDiskFileSystem.
type gitDiskFile struct {
	gitSpoolFile
	disk *gitDiskFileSystem
}

// See io.Writer: a pack's or an index's.
func (self *gitDiskFile) Write(p []byte) (int, error) {
	if self.disk.write != nil {
		if err := self.disk.write(len(p)); err != nil {
			return 0, err
		}
	}
	self.disk.packedByteCount.Add(int64(len(p)))
	return self.gitSpoolFile.Write(p)
}

// See io.WriterAt: a spool's.
func (self *gitDiskFile) WriteAt(p []byte, offset int64) (int, error) {
	if self.disk.write != nil {
		if err := self.disk.write(len(p)); err != nil {
			return 0, err
		}
	}
	self.disk.spooledByteCount.Add(int64(len(p)))
	return self.gitSpoolFile.WriteAt(p, offset)
}

// Has the store write through a gitDiskFileSystem.
func gitTestDisk(store *GitStore) *gitDiskFileSystem {
	disk := &gitDiskFileSystem{GitFileSystem: store.fileSystem.GitFileSystem}
	store.fileSystem.GitFileSystem = disk
	return disk
}

// The store's packs and their bytes. Fails the test where something half written is beside them.
func gitStoreTestPackByteCount(t *testing.T, directory string) (int, int64) {
	t.Helper()
	if left := gitStoreTestTemporaries(t, directory); 0 < len(left) {
		t.Errorf("%v is left", left)
	}
	names, err := filepath.Glob(filepath.Join(directory, "objects/pack/*.pack"))
	if err != nil {
		t.Fatal(err)
	}
	byteCount := int64(0)
	for _, name := range names {
		info, err := os.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		byteCount += info.Size()
	}
	return len(names), byteCount
}

// The files half written beside the store's packs.
func gitStoreTestTemporaries(t *testing.T, directory string) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(directory, "objects/pack/tmp_*"))
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// A fetch's pack built in parts by several goroutines is one stock git takes, holds all it should, and is close to the
// size of one built by a single goroutine; a part that fails fails the pack with its own error and leaves nothing.
func TestStorePacksInParts(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("one processor packs in one part")
	}
	ctx := t.Context()
	byteCounts := map[int]int64{}
	for _, workerCount := range []int{1, 4} {
		settings := gitStoreTestSettings(&gitStoreTestClock{now: time.Now()})
		settings.PackWorkerCount, settings.PackPartByteCount = workerCount, 8*1024
		directory := filepath.Join(t.TempDir(), "store.git")
		store := gitStoreTestOpen(t, directory, settings)
		disk := gitTestDisk(store)
		_, oids, err := gitStoreTestChain(ctx, store, NewId(), t.TempDir(), "history", 60)
		if err != nil {
			t.Fatal(err)
		}
		// the spool, the pack and its index, and a file for each part
		if created := disk.createdCount.Load(); (created == 3) != (workerCount == 1) {
			t.Fatalf("%d workers made %d files", workerCount, created)
		}
		count, byteCount := gitStoreTestPackByteCount(t, directory)
		if count != 1 {
			t.Fatalf("%d workers wrote %d packs", workerCount, count)
		}
		byteCounts[workerCount] = byteCount
		gitStoreTestHolds(t, directory, settings, oids, fmt.Sprintf("packed by %d workers", workerCount))
		names, _ := filepath.Glob(filepath.Join(directory, "objects/pack/*.pack"))
		gitStock(t, directory, "index-pack", "--strict", "-o", filepath.Join(t.TempDir(), "strict.idx"), names[0])

		oidObjects := map[EvsGitOid]*gitPackedObject{}
		inputs := []*gitPackInput{}
		for _, oid := range oids {
			kind, content, err := store.read(ctx, oid)
			if err != nil {
				t.Fatal(err)
			}
			packType, err := evsGitPackType(kind)
			if err != nil {
				t.Fatal(err)
			}
			if oidObjects[oid] == nil {
				inputs = append(inputs, &gitPackInput{oid: oid, packType: packType, size: int64(len(content))})
			}
			oidObjects[oid] = &gitPackedObject{kind: kind, content: content}
		}
		failed := errors.New("an object that does not read")
		_, err = store.writePack(ctx, inputs, func(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
			if oid == oids[len(oids)/2] {
				return "", 0, nil, failed
			}
			object := oidObjects[oid]
			return object.kind, int64(len(object.content)), io.NopCloser(bytes.NewReader(object.content)), nil
		}, true)
		if !errors.Is(err, failed) {
			t.Fatalf("%d workers: %v", workerCount, err)
		}
		if count, _ := gitStoreTestPackByteCount(t, directory); count != 1 {
			t.Fatalf("%d workers: a pack that failed stands", workerCount)
		}
	}
	if byteCounts[1]*5/4 < byteCounts[4] {
		t.Fatalf("packed in parts: %d bytes, in one %d", byteCounts[4], byteCounts[1])
	}
}

// Packing holds PackWindowByteCount of memory at most, the workers' together: large files are read by one goroutine with
// no other beside it, and what the heap holds as each is read stays under the budget, where ten of them with their
// indexes would take four times as much. A phone's and a page's settings pack on one goroutine.
func TestStorePackingHoldsItsBudget(t *testing.T) {
	ctx := t.Context()
	settings := gitStoreTestSettings(&gitStoreTestClock{now: time.Now()})
	settings.PackWindowByteCount, settings.PackDeltaObjectByteCount, settings.PackPartByteCount = 8*1024*1024, 2*1024*1024, 256*1024
	directory := filepath.Join(t.TempDir(), "store.git")
	store := gitStoreTestOpen(t, directory, settings)

	random := rand.New(rand.NewPCG(3, 4))
	text := func(byteCount int) []byte {
		content := make([]byte, 0, byteCount+17)
		for len(content) < byteCount {
			content = fmt.Appendf(content, "%016x\n", random.Uint64())
		}
		return content
	}
	const largeByteCount = 1536 * 1024
	oidContents := map[EvsGitOid][]byte{}
	inputs := []*gitPackInput{}
	take := func(content []byte) {
		oid := evsGitObjectOid(evsGitBlobKind, content)
		oidContents[oid] = content
		inputs = append(inputs, &gitPackInput{oid: oid, packType: evsGitPackBlob, size: int64(len(content))})
	}
	large := text(largeByteCount)
	for at := range 12 {
		version := bytes.Clone(large)
		copy(version[at*4096:], text(256))
		take(version)
	}
	for range 200 {
		take(text(32 * 1024))
	}
	heap := func() int64 {
		runtime.GC()
		stats := runtime.MemStats{}
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	before, peak := heap(), atomic.Int64{}
	openCount, smallCount := atomic.Int64{}, atomic.Int64{}
	_, err := store.writePack(ctx, inputs, func(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
		content := oidContents[oid]
		if largeByteCount <= len(content) {
			if opened := openCount.Add(1); opened != 1 || smallCount.Load() != 0 {
				t.Errorf("a large file is read beside %d others, after %d small ones", opened-1, smallCount.Load())
			}
			peak.Store(max(peak.Load(), heap()-before))
		} else {
			smallCount.Add(1)
			openCount.Add(1)
		}
		return evsGitBlobKind, int64(len(content)), &gitCountedReader{Reader: bytes.NewReader(content), openCount: &openCount}, nil
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if smallCount.Load() != 200 {
		t.Fatalf("%d small files read", smallCount.Load())
	}
	// besides the objects, a deflater and the buffers of the files
	if limit := settings.PackWindowByteCount + 4*1024*1024; limit < peak.Load() || peak.Load() < largeByteCount {
		t.Fatalf("packing held %d bytes, of at most %d", peak.Load(), limit)
	}
	t.Logf("a budget of %d bytes, at most %d held", settings.PackWindowByteCount, peak.Load())
	gitStock(t, directory, "fsck", "--full", "--strict", "--no-dangling")

	light := DefaultGitSettings()
	light.packLight()
	for _, settings := range []*GitSettings{DefaultGitSettings(), light} {
		if !gitPackTried(settings, settings.PackDeltaObjectByteCount, settings.PackWindowByteCount) {
			t.Errorf("a file of %d bytes does not fit a budget of %d", settings.PackDeltaObjectByteCount, settings.PackWindowByteCount)
		}
	}
	light.PackPartByteCount = 1
	builder := &gitPackBuilder{settings: light, part: store.writePart}
	if alone, parts := builder.split(inputs); len(alone) != len(inputs) || parts != nil {
		t.Errorf("a phone packs in %d parts", len(parts))
	}
}

// An object's content open to read, counted until it is closed.
type gitCountedReader struct {
	*bytes.Reader
	openCount *atomic.Int64
}

// See io.Closer.
func (self *gitCountedReader) Close() error {
	self.openCount.Add(-1)
	return nil
}

// A history a fetch spooled in many turns, each pack holding whole what the others hold as well, is one pack after the
// next upkeep though they are few, close to the size of the history packed at once.
func TestStoreJoinsAFetchOfManyPacks(t *testing.T) {
	ctx := t.Context()
	byteCounts := map[bool]int64{}
	for _, inTurns := range []bool{false, true} {
		settings := gitStoreTestSettings(&gitStoreTestClock{now: time.Now()})
		settings.StorePackCount, settings.StoreJoinByteCount = DefaultGitSettings().StorePackCount, 1024
		if inTurns {
			settings.StoreSpoolByteCount = 32 * 1024
		}
		directory := filepath.Join(t.TempDir(), "store.git")
		store := gitStoreTestOpen(t, directory, settings)
		_, oids, err := gitStoreTestChain(ctx, store, NewId(), t.TempDir(), "history", 60)
		if err != nil {
			t.Fatal(err)
		}
		if count, byteCount := gitStoreTestPackByteCount(t, directory); (1 < count) != inTurns || settings.StorePackCount <= count {
			t.Fatalf("a fetch in turns %v wrote %d packs", inTurns, count)
		} else {
			t.Logf("a fetch in turns %v wrote %d packs of %d bytes", inTurns, count, byteCount)
		}
		if _, err := store.upkeep(ctx, &gitStoreUpkeepArgs{}); err != nil {
			t.Fatal(err)
		}
		count, byteCount := gitStoreTestPackByteCount(t, directory)
		if count != 1 {
			t.Fatalf("a fetch in turns %v is %d packs after an upkeep", inTurns, count)
		}
		byteCounts[inTurns] = byteCount
		gitStoreTestHolds(t, directory, settings, oids, fmt.Sprintf("a fetch in turns %v", inTurns))
	}
	if byteCounts[false]*5/4 < byteCounts[true] {
		t.Fatalf("joined: %d bytes, packed at once %d", byteCounts[true], byteCounts[false])
	}
	t.Logf("joined: %d bytes, packed at once %d", byteCounts[true], byteCounts[false])
}

// A hundred small fetches, an upkeep after each as a connected device has, by the default settings: one of too few
// objects for a pack is written into none, one of a pack is written again less than twice in all, and the commit-graph
// is not written for each.
func TestStoreSmallFetchesAreNotWrittenAgainAndAgain(t *testing.T) {
	ctx := t.Context()
	settings := DefaultGitSettings()
	for _, commitCount := range []int{2, 20} {
		directory := filepath.Join(t.TempDir(), "store.git")
		store := gitStoreTestOpen(t, directory, settings)
		if _, _, err := gitStoreTestChain(ctx, store, NewId(), t.TempDir(), "the first clone", 300); err != nil {
			t.Fatal(err)
		}
		if _, err := store.upkeep(ctx, &gitStoreUpkeepArgs{}); err != nil {
			t.Fatal(err)
		}
		disk := gitTestDisk(store)
		fetched, joined, last := int64(0), int64(0), []EvsGitOid(nil)
		for at := range 100 {
			start := disk.packedByteCount.Load()
			_, oids, err := gitStoreTestChain(ctx, store, NewId(), t.TempDir(), fmt.Sprintf("fetch %d", at), commitCount)
			if err != nil {
				t.Fatal(err)
			}
			written := disk.packedByteCount.Load()
			if _, err := store.upkeep(ctx, &gitStoreUpkeepArgs{}); err != nil {
				t.Fatal(err)
			}
			fetched, joined, last = fetched+written-start, joined+disk.packedByteCount.Load()-written, oids
		}
		count, byteCount := gitStoreTestPackByteCount(t, directory)
		t.Logf("100 fetches of %d objects: %d bytes of packs fetched, %d written again by joins, %d packs of %d bytes stand, %d bytes spooled, %d commit-graphs of %d bytes",
			5*commitCount, fetched, joined, count, byteCount, disk.spooledByteCount.Load(), disk.graphCount, disk.graphByteCount)
		if 50 < disk.graphCount || 2*fetched < disk.graphByteCount {
			t.Fatalf("fetches of %d objects wrote %d commit-graphs of %d bytes", 5*commitCount, disk.graphCount, disk.graphByteCount)
		}
		if (0 < fetched) != (settings.StoreLooseObjectCount <= 5*commitCount) {
			t.Fatalf("fetches of %d objects wrote %d bytes of packs", 5*commitCount, fetched)
		}
		if 2*fetched < joined {
			t.Fatalf("fetches of %d objects: %d bytes written again for %d fetched", 5*commitCount, joined, fetched)
		}
		gitStoreTestHolds(t, directory, settings, last, "after a hundred fetches")
	}
}

// What a fetch or a clone a full disk stopped says, before `fatal:` takes the place of `git:`.
const gitStoreTestFullDisk = "git: the disk is full: nothing was added; free some space and run the command again"

// A fetch that meets a full disk, or whose command is cancelled, at any point of its spool, its parts or its pack ends
// with that error, naming no path, and leaves nothing half written; what the store held stands, and the same fetch
// again stands whole.
func TestStoreSpoolGoesWithItsCommand(t *testing.T) {
	settings := gitStoreTestSettings(&gitStoreTestClock{now: time.Now()})
	settings.PackPartByteCount, settings.StoreSpoolByteCount = 8*1024, 64*1024
	const hostPath = "/a/path/of/this/host"
	// each stops a fetch at the write that takes it past so many bytes
	stops := map[string]func(cancel func()) error{
		"a full disk": func(cancel func()) error {
			return &fs.PathError{Op: "write", Path: hostPath, Err: syscall.ENOSPC}
		},
		"a cancelled command": func(cancel func()) error {
			cancel()
			return nil
		},
	}
	wants := map[string]error{"a full disk": syscall.ENOSPC, "a cancelled command": context.Canceled}
	for name, stop := range stops {
		stoppedCount := 0
		for budget := int64(0); ; budget += 24 * 1024 {
			directory, worktree, id := filepath.Join(t.TempDir(), "store.git"), t.TempDir(), NewId()
			store := gitStoreTestOpen(t, directory, settings)
			_, before, err := gitStoreTestChain(t.Context(), store, NewId(), t.TempDir(), "before", 4)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			disk, left := gitTestDisk(store), atomic.Int64{}
			left.Store(budget)
			disk.write = func(byteCount int) error {
				if 0 <= left.Add(-int64(byteCount)) {
					return nil
				}
				return stop(cancel)
			}
			_, _, err = gitStoreTestChain(ctx, store, id, worktree, "after", 60)
			cancel()
			if 0 <= left.Load() {
				if err != nil {
					t.Fatal(err)
				}
				break
			}
			when := fmt.Sprintf("%s after %d bytes", name, budget)
			if err == nil && name == "a cancelled command" {
				// at its last writes, past which nothing asks
				gitStoreTestPackByteCount(t, directory)
				continue
			}
			if !errors.Is(err, wants[name]) || strings.Contains(err.Error(), hostPath) {
				t.Fatalf("%s: %v", when, err)
			}
			// as a fetch or a clone says it
			worded := gitNothingAdded(err)
			if full := name == "a full disk"; full != errors.Is(worded, ErrGitDiskFull) || full != (worded.Error() == gitStoreTestFullDisk) || !errors.Is(worded, wants[name]) {
				t.Fatalf("%s: a person reads %q", when, worded)
			}
			stoppedCount += 1
			// fails where a file is left
			gitStoreTestPackByteCount(t, directory)
			gitStoreTestHolds(t, directory, settings, before, when)
			disk.write = nil
			_, after, err := gitStoreTestChain(t.Context(), store, id, worktree, "after", 60)
			if err != nil {
				t.Fatalf("again after %s: %v", when, err)
			}
			gitStoreTestPackByteCount(t, directory)
			gitStoreTestHolds(t, directory, settings, append(before, after...), "again after "+when)
		}
		if stoppedCount < 10 {
			t.Fatalf("%s: %d stops, too few to say anything", name, stoppedCount)
		}
	}
}

// The store the process of TestStoreSpoolProcess spools into; empty when it is run by itself.
const gitStoreTestSpoolEnv = "UR_TEST_GIT_STORE_SPOOL"

// The process TestStoreSpoolOfAKilledProcess kills: it spools and waits.
func TestStoreSpoolProcess(t *testing.T) {
	directory := os.Getenv(gitStoreTestSpoolEnv)
	if directory == "" {
		return
	}
	ctx := t.Context()
	store := gitStoreTestOpen(t, directory, DefaultGitSettings())
	if err := store.lock(ctx, false); err != nil {
		t.Fatal(err)
	}
	writer, err := store.writer()
	if err != nil {
		t.Fatal(err)
	}
	for at := range 100 {
		content := fmt.Appendf(nil, "a file a fetch brought %d\n", at)
		if _, err := writer.Write(ctx, evsGitBlobKind, bytes.NewReader(content), int64(len(content))); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("spooled")
	io.Copy(io.Discard, os.Stdin)
}

// A spool stands while its command lives, whatever else runs on the store, and goes at the next command that writes, the
// next upkeep, or the client's start once that command was killed, however new it is. What stock git has half written
// is git's own to take.
func TestStoreSpoolOfAKilledProcess(t *testing.T) {
	ctx := t.Context()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultGitSettings()
	network := t.TempDir()
	directory := filepath.Join(network, "store.git")
	next := map[string]func(store *GitStore) error{
		"a command that writes": func(store *GitStore) error {
			_, _, err := gitStoreTestChain(ctx, store, NewId(), t.TempDir(), "next", 1)
			return err
		},
		"an upkeep": func(store *GitStore) error {
			_, err := store.upkeep(ctx, &gitStoreUpkeepArgs{})
			return err
		},
		"the client's start": func(store *GitStore) error {
			client := &EvsClient{args: &EvsClientArgs{GitDirectory: network, Git: settings}}
			client.sweepGitStores(ctx)
			return nil
		},
	}
	_, held, err := gitStoreTestChain(ctx, gitStoreTestOpen(t, directory, settings), NewId(), t.TempDir(), "before", 3)
	if err != nil {
		t.Fatal(err)
	}
	stock := filepath.Join(directory, "objects/pack/tmp_pack_stock")
	if err := os.WriteFile(stock, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, run := range next {
		command := exec.Command(executable, "-test.run=^TestStoreSpoolProcess$", "-test.v")
		command.Env = append(os.Environ(), gitStoreTestSpoolEnv+"="+directory)
		stdin, err := command.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := command.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { command.Process.Kill() })
		scanner, spooled := bufio.NewScanner(stdout), false
		for !spooled && scanner.Scan() {
			spooled = scanner.Text() == "spooled"
		}
		if !spooled {
			t.Fatal("the process never spooled")
		}
		store := gitStoreTestOpen(t, directory, settings)
		if err := run(store); err != nil {
			t.Fatal(err)
		}
		if left := gitStoreTestTemporaries(t, directory); len(left) != 2 {
			t.Fatalf("%s took a live command's spool: %v stand", name, left)
		}
		if err := command.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		command.Wait()
		stdin.Close()
		if left := gitStoreTestTemporaries(t, directory); len(left) != 2 {
			t.Fatalf("after the kill %v stand", left)
		}
		if err := run(store); err != nil {
			t.Fatal(err)
		}
		if left := gitStoreTestTemporaries(t, directory); !slices.Equal(left, []string{stock}) {
			t.Fatalf("after %s %v stand", name, left)
		}
	}
	gitStoreTestHolds(t, directory, settings, held, "after every kill")
}
