//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The device's store under commands that stop at any step, several processes at once, and gc racing a borrower
// (DESIGN-COMPUTE §52.2; CO-181, D-JJ-1, R-JJ-1, R-JJ-6; JJ-3, JJ-4, JJ-10), read back by stock git.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What a stopped command's file systems answer.
var errGitTestStopped = errors.New("the process stopped here")

// Counts the changes a command makes to its files, and at a chosen one stops: every call after it fails, its deferred
// cleanups' among them, so what stands is what a killed process leaves.
type gitTestStop struct {
	// The changes left before the stop; negative never stops.
	left    int
	stopped bool
}

// Whether a change may go on.
func (self *gitTestStop) change() error {
	if self.left == 0 {
		self.stopped = true
	}
	if self.stopped {
		return errGitTestStopped
	}
	self.left -= 1
	return nil
}

// A file system that stops with its command.
type gitStoppedFileSystem struct {
	GitFileSystem
	stop *gitTestStop
}

func (self *gitStoppedFileSystem) Lstat(name string) (fs.FileInfo, error) {
	if self.stop.stopped {
		return nil, errGitTestStopped
	}
	return self.GitFileSystem.Lstat(name)
}

func (self *gitStoppedFileSystem) Open(name string) (io.ReadCloser, error) {
	if self.stop.stopped {
		return nil, errGitTestStopped
	}
	return self.GitFileSystem.Open(name)
}

func (self *gitStoppedFileSystem) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	if err := self.stop.change(); err != nil {
		return nil, err
	}
	return self.GitFileSystem.Create(name, perm, exclusive)
}

func (self *gitStoppedFileSystem) Rename(oldName string, newName string) error {
	if err := self.stop.change(); err != nil {
		return err
	}
	return self.GitFileSystem.Rename(oldName, newName)
}

func (self *gitStoppedFileSystem) Remove(name string) error {
	if err := self.stop.change(); err != nil {
		return err
	}
	return self.GitFileSystem.Remove(name)
}

func (self *gitStoppedFileSystem) MkdirAll(name string, perm fs.FileMode) error {
	if err := self.stop.change(); err != nil {
		return err
	}
	return self.GitFileSystem.MkdirAll(name, perm)
}

// Stops the store's command after count more changes.
func gitTestStopStore(store *GitStore, stop *gitTestStop) {
	store.fileSystem.GitFileSystem = &gitStoppedFileSystem{GitFileSystem: store.fileSystem.GitFileSystem, stop: stop}
}

// The settings of a store that packs and prunes at a few objects, on a clock.
func gitStoreTestSettings(clock Clock) *GitSettings {
	settings := DefaultGitSettings()
	settings.Clock = clock
	settings.StoreLooseObjectCount = 10
	settings.StoreLoosePackCount = 5
	settings.StorePackCount = 1
	return settings
}

// A clock that says one time.
type gitStoreTestClock struct {
	Clock
	now time.Time
}

func (self *gitStoreTestClock) Now() time.Time { return self.now }

// Opens the store, closed with the test.
func gitStoreTestOpen(t *testing.T, directory string, settings *GitSettings) *GitStore {
	t.Helper()
	store, err := openGitStore(directory, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

// Writes one commit over a few files through a writer, what a commit names before it: the commit's oid and every oid
// written.
func gitStoreTestCommit(write func(kind string, content []byte) (EvsGitOid, error), parent *EvsGitOid, label string, timeSeconds int64) (EvsGitOid, []EvsGitOid, error) {
	random := rand.New(rand.NewPCG(uint64(timeSeconds), 7))
	oids := []EvsGitOid{}
	tree := &EvsGitTree{}
	for at := range 3 {
		content := &bytes.Buffer{}
		for line := range 60 {
			fmt.Fprintf(content, "%s file %d line %d\n", label, at, line)
		}
		fmt.Fprintf(content, "%x\n", random.Uint64())
		oid, err := write(evsGitBlobKind, content.Bytes())
		if err != nil {
			return EvsGitOid{}, nil, err
		}
		oids = append(oids, oid)
		tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: EvsGitModeFile, Name: fmt.Appendf(nil, "file%d.txt", at), Oid: oid})
	}
	encoded, err := tree.Encode()
	if err != nil {
		return EvsGitOid{}, nil, err
	}
	treeOid, err := write(evsGitTreeKind, encoded)
	if err != nil {
		return EvsGitOid{}, nil, err
	}
	who, err := (&EvsGitIdent{Name: []byte("a"), Email: []byte("a@example.com"), TimeSeconds: timeSeconds, TimeZone: "+0000"}).Encode()
	if err != nil {
		return EvsGitOid{}, nil, err
	}
	commit := &EvsGitCommit{TreeOid: treeOid, Author: who, Committer: who, Message: []byte(label + "\n")}
	if parent != nil {
		commit.ParentOids = []EvsGitOid{*parent}
	}
	if encoded, err = commit.Encode(); err != nil {
		return EvsGitOid{}, nil, err
	}
	commitOid, err := write(evsGitCommitKind, encoded)
	return commitOid, append(oids, treeOid, commitOid), err
}

// Writes a chain of commits into the store as a fetch would and registers its tip for a worktree at directory: the tip
// and every oid.
func gitStoreTestChain(ctx context.Context, store *GitStore, id Id, directory string, label string, count int) (EvsGitOid, []EvsGitOid, error) {
	if err := store.lock(ctx, false); err != nil {
		return EvsGitOid{}, nil, err
	}
	defer store.release()
	writer, err := store.writer()
	if err != nil {
		return EvsGitOid{}, nil, err
	}
	defer writer.Abort()
	write := func(kind string, content []byte) (EvsGitOid, error) {
		return writer.Write(ctx, kind, bytes.NewReader(content), int64(len(content)))
	}
	var tip *EvsGitOid
	all := []EvsGitOid{}
	for at := range count {
		oid, oids, err := gitStoreTestCommit(write, tip, label+" "+strconv.Itoa(at), 1700000000+int64(at))
		if err != nil {
			return EvsGitOid{}, nil, err
		}
		tip, all = &oid, append(all, oids...)
	}
	if err := writer.Finish(ctx); err != nil {
		return EvsGitOid{}, nil, err
	}
	return *tip, all, store.register(id, &gitStoreWorktree{Directory: directory, SeenMs: store.clock.Now().UnixMilli()}, []EvsGitOid{*tip})
}

// Fails unless a fresh look at the store reads every oid as itself, and stock git's fsck passes over it.
func gitStoreTestHolds(t *testing.T, directory string, settings *GitSettings, oids []EvsGitOid, when string) {
	t.Helper()
	store, err := openGitStore(directory, settings)
	if err != nil {
		t.Fatalf("%s: %v", when, err)
	}
	defer store.Close()
	for _, oid := range oids {
		kind, content, err := store.read(context.Background(), oid)
		if err != nil || evsGitObjectOid(kind, content) != oid {
			t.Fatalf("%s: %s reads as %s, %v", when, oid, kind, err)
		}
	}
	gitStock(t, directory, "fsck", "--full", "--strict", "--no-dangling")
}

// A write into the store that stops at any step leaves a store stock git passes, holding all it held; the same write
// made again then stands whole.
func TestStoreWriteStopsAnywhere(t *testing.T) {
	ctx := context.Background()
	settings := gitStoreTestSettings(&gitStoreTestClock{now: time.Now()})
	for _, count := range []int{1, 4} {
		steps := 0
		for ; ; steps += 1 {
			directory := filepath.Join(t.TempDir(), "store.git")
			_, before, err := gitStoreTestChain(ctx, gitStoreTestOpen(t, directory, settings), NewId(), t.TempDir(), "before", 2)
			if err != nil {
				t.Fatal(err)
			}
			id, worktree := NewId(), t.TempDir()
			stopping := gitStoreTestOpen(t, directory, settings)
			stop := &gitTestStop{left: steps}
			gitTestStopStore(stopping, stop)
			_, _, err = gitStoreTestChain(ctx, stopping, id, worktree, "after", count)
			stopping.Close()
			if !stop.stopped {
				if err != nil {
					t.Fatal(err)
				}
				break
			}
			if err == nil {
				t.Fatalf("a write of %d commits stopped at step %d answered success", count, steps)
			}
			gitStoreTestHolds(t, directory, settings, before, fmt.Sprintf("stopped at step %d", steps))
			_, after, err := gitStoreTestChain(ctx, gitStoreTestOpen(t, directory, settings), id, worktree, "after", count)
			if err != nil {
				t.Fatalf("again after step %d: %v", steps, err)
			}
			gitStoreTestHolds(t, directory, settings, append(before, after...), fmt.Sprintf("written again after step %d", steps))
		}
		if steps < 10 {
			t.Fatalf("a write of %d commits is %d steps, too few to say anything", count, steps)
		}
	}
}

// An index that says it lists four billion objects and lists none costs no memory for them, and an upkeep leaves a pack of
// more objects than it lists as it stands: a container's agents write its store's files as they please.
func TestStorePackCountIsNoAllocation(t *testing.T) {
	ctx := context.Background()
	settings := gitStoreTestSettings(&gitStoreTestClock{now: time.Now()})
	directory := filepath.Join(t.TempDir(), "store.git")
	id, worktree := NewId(), t.TempDir()
	held := []EvsGitOid{}
	for _, label := range []string{"first", "second", "third"} {
		_, oids, err := gitStoreTestChain(ctx, gitStoreTestOpen(t, directory, settings), id, worktree, label, 4)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, oids...)
	}
	limited := *settings
	limited.PackObjectCount = 1
	store := gitStoreTestOpen(t, directory, &limited)
	header := append(slices.Clone(gitPackIndexMagic), bytes.Repeat([]byte{0xff}, 4*256)...)
	packHeader := []byte{'P', 'A', 'C', 'K', 0, 0, 0, 2, 0xff, 0xff, 0xff, 0xff}
	claimed, err := newGitPack("claimed", &gitPackTestFile{Reader: bytes.NewReader(header), size: 1 << 40}, &gitPackTestFile{Reader: bytes.NewReader(packHeader), size: 1 << 40})
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := store.packObjects(claimed); !errors.Is(err, ErrGitPackCorrupt) {
		t.Fatalf("%d rows of an index that holds none: %v", len(rows), err)
	}
	packs := func() []string {
		names, err := filepath.Glob(filepath.Join(directory, "objects/pack/*.pack"))
		if err != nil {
			t.Fatal(err)
		}
		return names
	}
	if _, err := store.upkeep(ctx, &gitStoreUpkeepArgs{}); err != nil {
		t.Fatal(err)
	}
	before := packs()
	if len(before) < 2 {
		t.Fatalf("the store holds %d packs, too few to join", len(before))
	}
	if result, err := store.upkeep(ctx, &gitStoreUpkeepArgs{}); err != nil || result.JoinedCount != 0 || !slices.Equal(packs(), before) {
		t.Fatalf("packs past the count were joined: %+v, %v", result, err)
	}
	if result, err := gitStoreTestOpen(t, directory, settings).upkeep(ctx, &gitStoreUpkeepArgs{}); err != nil || result.JoinedCount == 0 {
		t.Fatalf("packs within the count were not joined: %+v, %v", result, err)
	}
	gitStoreTestHolds(t, directory, settings, held, "once joined")
}

// The packers a store's upkeep runs with: this process's, and stock git's pack-objects.
func gitStoreTestPackers(t *testing.T) []GitStorePacker {
	return []GitStorePacker{nil, func(ctx context.Context, directory string, prefix string, list io.Reader) (string, error) {
		content, err := io.ReadAll(list)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(gitStockInput(t, directory, string(content), "pack-objects", "-q", "objects/pack/"+prefix)), nil
	}}
}

// An upkeep that packs, joins and prunes, stopped at any step, keeps every object a root reaches, and the next one
// finishes: nothing loose, one pack, and what nothing reached gone once it is past its age.
func TestStoreUpkeepStopsAnywhere(t *testing.T) {
	ctx := context.Background()
	for _, packer := range gitStoreTestPackers(t) {
		steps := 0
		for ; ; steps += 1 {
			directory := filepath.Join(t.TempDir(), "store.git")
			clock := &gitStoreTestClock{now: time.Now()}
			settings := gitStoreTestSettings(clock)
			store := gitStoreTestOpen(t, directory, settings)
			kept := []EvsGitOid{}
			// one chain written as a pack, one loose, and one of each nothing reaches once its worktree is forgotten
			gone := []EvsGitOid{}
			for at, count := range []int{4, 1, 4, 1} {
				id := NewId()
				_, oids, err := gitStoreTestChain(ctx, store, id, t.TempDir(), "chain "+strconv.Itoa(at), count)
				if err != nil {
					t.Fatal(err)
				}
				if at < 2 {
					kept = append(kept, oids...)
				} else {
					gone = append(gone, oids...)
					if err := store.forget(id); err != nil {
						t.Fatal(err)
					}
				}
			}
			clock.now = clock.now.Add(settings.StorePruneAge + time.Hour)
			stopping := gitStoreTestOpen(t, directory, settings)
			stop := &gitTestStop{left: steps}
			gitTestStopStore(stopping, stop)
			_, err := stopping.upkeep(ctx, &gitStoreUpkeepArgs{packer: packer, prune: true, now: true})
			stopping.Close()
			if stop.stopped {
				gitStoreTestHolds(t, directory, settings, kept, fmt.Sprintf("an upkeep stopped at step %d", steps))
				if _, err := gitStoreTestOpen(t, directory, settings).upkeep(ctx, &gitStoreUpkeepArgs{packer: packer, prune: true, now: true}); err != nil {
					t.Fatalf("the upkeep after step %d: %v", steps, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			gitStoreTestHolds(t, directory, settings, kept, fmt.Sprintf("the upkeep after step %d", steps))
			after := gitStoreTestOpen(t, directory, settings)
			for _, oid := range gone {
				if held, err := after.has(oid); err != nil || held {
					t.Fatalf("after step %d, %s nothing reaches still stands: %v", steps, oid, err)
				}
			}
			if packs := after.packs.list(); len(packs) != 1 {
				t.Fatalf("after step %d, %d packs", steps, len(packs))
			}
			if !stop.stopped {
				break
			}
		}
		if steps < 20 {
			t.Fatalf("an upkeep is %d steps, too few to say anything", steps)
		}
	}
}

// JJ-3's store half: what a registered worktree's tips reach stands however old it is, a tip its branch no longer names
// too; a worktree whose directory is gone keeps its own 30 days; and a store that holds what names objects unread, or a
// root that is missing, prunes nothing.
func TestStorePruneKeepsWhatItCannotProveUnreached(t *testing.T) {
	ctx := context.Background()
	clock := &gitStoreTestClock{now: time.Now()}
	settings := gitStoreTestSettings(clock)
	directory := filepath.Join(t.TempDir(), "store.git")
	store := gitStoreTestOpen(t, directory, settings)
	away := filepath.Join(t.TempDir(), "away")
	_, kept, err := gitStoreTestChain(ctx, store, NewId(), away, "of a worktree away", 4)
	if err != nil {
		t.Fatal(err)
	}
	unreachedId := NewId()
	_, unreached, err := gitStoreTestChain(ctx, store, unreachedId, t.TempDir(), "unreached", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.forget(unreachedId); err != nil {
		t.Fatal(err)
	}
	upkeep := func() (*gitStoreUpkeepResult, error) {
		return gitStoreTestOpen(t, directory, settings).upkeep(ctx, &gitStoreUpkeepArgs{prune: true, now: true})
	}
	holds := func(oids []EvsGitOid) bool {
		t.Helper()
		fresh := gitStoreTestOpen(t, directory, settings)
		for _, oid := range oids {
			held, err := fresh.has(oid)
			if err != nil {
				t.Fatal(err)
			}
			if !held {
				return false
			}
		}
		return true
	}

	clock.now = clock.now.Add(settings.StorePruneAge - time.Hour)
	if result, err := upkeep(); err != nil || !result.Pruned || result.PrunedCount != 0 {
		t.Fatalf("before the prune age: %+v, %v", result, err)
	}
	clock.now = clock.now.Add(2 * time.Hour)
	for _, name := range []string{"worktrees/linked", "logs/HEAD", "shallow", "objects/info/alternates"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(directory, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, name), []byte("\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := upkeep(); !errors.Is(err, ErrGitStoreUnproven) || !holds(unreached) {
			t.Fatalf("a store that holds %s was pruned: %v", name, err)
		}
		if err := os.Remove(filepath.Join(directory, name)); err != nil {
			t.Fatal(err)
		}
	}
	missing := NewId()
	if err := store.register(missing, &gitStoreWorktree{Directory: away, SeenMs: clock.now.UnixMilli()}, []EvsGitOid{{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := upkeep(); !errors.Is(err, ErrGitStoreUnproven) || !holds(unreached) {
		t.Fatalf("a store with a root that is missing was pruned: %v", err)
	}
	if err := store.forget(missing); err != nil {
		t.Fatal(err)
	}
	if _, err := upkeep(); err != nil || holds(unreached[:1]) || !holds(kept) {
		t.Fatalf("past the prune age: unreached held %v, kept held %v, %v", holds(unreached[:1]), holds(kept), err)
	}
	clock.now = clock.now.Add(settings.StoreForgetAge)
	if result, err := upkeep(); err != nil || result.ForgottenCount != 1 || holds(kept[:1]) {
		t.Fatalf("past the forget age: %+v, held %v, %v", result, holds(kept[:1]), err)
	}
}

// JJ-4's store half: an erase stopped at any step is finished by the next, and then no object or half-written pack holds
// the content, while everything else reads.
func TestStoreEraseStopsAnywhere(t *testing.T) {
	ctx := context.Background()
	settings := gitStoreTestSettings(&gitStoreTestClock{now: time.Now()})
	chosen := func(ctx context.Context, content io.Reader) (bool, error) {
		held, err := io.ReadAll(content)
		return bytes.HasPrefix(held, []byte("chain 0 2 file 1 ")) || bytes.HasPrefix(held, []byte("chain 1 0 file 2 ")), err
	}
	steps := 0
	for ; ; steps += 1 {
		directory := filepath.Join(t.TempDir(), "store.git")
		store := gitStoreTestOpen(t, directory, settings)
		oids := []EvsGitOid{}
		for at, count := range []int{4, 1} {
			_, written, err := gitStoreTestChain(ctx, store, NewId(), t.TempDir(), "chain "+strconv.Itoa(at), count)
			if err != nil {
				t.Fatal(err)
			}
			oids = append(oids, written...)
		}
		erased := []EvsGitOid{oids[2*5+1], oids[4*5+2]}
		stopping := gitStoreTestOpen(t, directory, settings)
		stop := &gitTestStop{left: steps}
		gitTestStopStore(stopping, stop)
		count, err := stopping.erase(ctx, nil, chosen)
		stopping.Close()
		if stop.stopped {
			if err == nil {
				t.Fatalf("an erase stopped at step %d answered success", steps)
			}
			if _, err := gitStoreTestOpen(t, directory, settings).erase(ctx, nil, chosen); err != nil {
				t.Fatalf("the erase after step %d: %v", steps, err)
			}
		} else if err != nil || count != len(erased) {
			t.Fatalf("%d erased, %v", count, err)
		}
		after := gitStoreTestOpen(t, directory, settings)
		for _, oid := range oids {
			held, err := after.has(oid)
			if err != nil || held == slices.Contains(erased, oid) {
				t.Fatalf("after step %d: %s held %v, %v", steps, oid, held, err)
			}
			if held {
				if _, _, err := after.read(ctx, oid); err != nil {
					t.Fatalf("after step %d: %v", steps, err)
				}
			}
		}
		names, err := filepath.Glob(filepath.Join(directory, "objects/pack/*"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			base := strings.TrimSuffix(strings.TrimSuffix(name, ".pack"), ".idx")
			if strings.HasPrefix(filepath.Base(name), "tmp") || !slices.Contains(names, base+".idx") || !slices.Contains(names, base+".pack") {
				t.Fatalf("after step %d: %s is left", steps, filepath.Base(name))
			}
		}
		known, err := after.erased()
		if err != nil || known[erased[0]].IsZero() || known[erased[1]].IsZero() {
			t.Fatalf("after step %d: the erased oids are not remembered: %v", steps, err)
		}
		if !stop.stopped {
			break
		}
	}
	if steps < 10 {
		t.Fatalf("an erase is %d steps, too few to say anything", steps)
	}
}

// After an erase, a worktree the store did not know settles no copy of the content from before it, and loses its own; the
// same content written and pushed since is a push's like any other, and moves into the store.
func TestStoreErasedContentPushedAnewIsKept(t *testing.T) {
	ctx := t.Context()
	settings := DefaultGitSettings()
	directory := filepath.Join(t.TempDir(), "store.git")
	content := []byte("erased, then pushed anew\n")
	worktree := func(writtenAt time.Time) (*GitRepository, EvsGitOid) {
		t.Helper()
		dir := t.TempDir()
		fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeFileSystem() })
		repository, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Settings: settings, Branch: "main"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { repository.Close() })
		first := true
		oids := []EvsGitOid{}
		tip, _, err := gitStoreTestCommit(func(kind string, held []byte) (EvsGitOid, error) {
			if first {
				held, first = content, false
			}
			oid, err := repository.objects.WriteGitObject(kind, held)
			oids = append(oids, oid)
			return oid, err
		}, nil, "a push", 1700000000)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filepath.Join(dir, gitObjectName(oids[0])), writtenAt, writtenAt); err != nil {
			t.Fatal(err)
		}
		if err := repository.refs.Set(GitRemotePrefix+"main", tip); err != nil {
			t.Fatal(err)
		}
		if err := repository.borrowFrom(directory, dir, true, nil); err != nil {
			t.Fatal(err)
		}
		return repository, oids[0]
	}
	first, blob := worktree(time.Now())
	if err := first.settle(ctx); err != nil {
		t.Fatal(err)
	}
	first.Close()
	store := gitStoreTestOpen(t, directory, settings)
	held := func() bool {
		t.Helper()
		held, err := store.has(blob)
		if err != nil {
			t.Fatal(err)
		}
		return held
	}
	if !held() {
		t.Fatal("the pushed content is not in the store")
	}
	if count, err := store.erase(ctx, nil, func(ctx context.Context, held io.Reader) (bool, error) {
		read, err := io.ReadAll(held)
		return bytes.Equal(read, content), err
	}); err != nil || count != 1 {
		t.Fatalf("%d erased, %v", count, err)
	}
	for _, row := range []struct {
		writtenAt time.Time
		kept      bool
	}{{writtenAt: time.Now().Add(-time.Hour), kept: false}, {writtenAt: time.Now().Add(time.Hour), kept: true}} {
		repository, _ := worktree(row.writtenAt)
		if err := repository.settle(ctx); err != nil {
			t.Fatal(err)
		}
		if repository.objects.Local(blob) {
			t.Errorf("a copy from %v is left in the worktree", row.writtenAt)
		}
		if held() != row.kept {
			t.Errorf("a copy from %v is in the store: %v, want %v", row.writtenAt, !row.kept, row.kept)
		}
	}
}

// The store's lock lets writers share, and a remover waits for those that hold it while those that come after it wait
// for it, so writers without end never keep a remover out.
func TestStoreLockServesARemoverInTurn(t *testing.T) {
	ctx := context.Background()
	settings := DefaultGitSettings()
	settings.StoreLockPollInterval = time.Millisecond
	directory := filepath.Join(t.TempDir(), "store.git")
	first, second := gitStoreTestOpen(t, directory, settings), gitStoreTestOpen(t, directory, settings)
	for _, store := range []*GitStore{first, second} {
		if err := store.lock(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	second.release()
	remover := gitStoreTestOpen(t, directory, settings)
	removing := make(chan error, 1)
	go func() { removing <- remover.lock(ctx, true) }()
	// the remover holds the turn once nobody else can take it
	turn, err := second.openLock(gitStoreTurnName)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { turn.Close() }()
	for {
		locked, err := second.host.lockFile(turn, true)
		if err != nil {
			t.Fatal(err)
		}
		if !locked {
			break
		}
		released, err := second.openLock(gitStoreTurnName)
		if err != nil {
			t.Fatal(err)
		}
		turn.Close()
		turn = released
	}
	late := make(chan error, 1)
	go func() { late <- second.lock(ctx, false) }()
	select {
	case err := <-removing:
		t.Fatalf("a remover did not wait for the command that holds the store: %v", err)
	case err := <-late:
		t.Fatalf("a command that came after the remover went before it: %v", err)
	default:
	}
	first.release()
	if err := <-removing; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-late:
		t.Fatalf("a command shared the store with a remover: %v", err)
	default:
	}
	remover.release()
	if err := <-late; err != nil {
		t.Fatal(err)
	}
	quick := *settings
	quick.StoreLockTimeout = 0
	if err := gitStoreTestOpen(t, directory, &quick).lock(ctx, true); !errors.Is(err, ErrGitStoreBusy) {
		t.Fatalf("a remover past its wait: %v", err)
	}
}

// The environment a test process of TestStoreManyProcesses runs under: its part, and the store.
const (
	gitStoreTestPartEnv      = "UR_TEST_GIT_STORE_PART"
	gitStoreTestDirectoryEnv = "UR_TEST_GIT_STORE_DIRECTORY"
)

// One process of TestStoreManyProcesses, nothing when run by itself.
func TestStoreProcess(t *testing.T) {
	part, directory := os.Getenv(gitStoreTestPartEnv), os.Getenv(gitStoreTestDirectoryEnv)
	if part == "" {
		return
	}
	ctx := context.Background()
	settings := gitStoreTestSettings(&gitStoreTestClock{now: time.Now().Add(2 * DefaultGitSettings().StorePruneAge)})
	for round := range 12 {
		store := gitStoreTestOpen(t, directory, settings)
		if part == "upkeep" {
			if _, err := store.upkeep(ctx, &gitStoreUpkeepArgs{prune: true, now: true}); err != nil && !errors.Is(err, ErrGitStoreBusy) {
				t.Fatal(err)
			}
			store.Close()
			continue
		}
		// a worktree that stays, and one whose directory goes, so there is always something to prune
		label := part + " " + strconv.Itoa(round)
		worktree := filepath.Join(filepath.Dir(directory), strings.ReplaceAll(label, " ", "-"))
		_, oids, err := gitStoreTestChain(ctx, store, NewId(), worktree, label, 1+round%4)
		if err != nil {
			t.Fatal(err)
		}
		passing := NewId()
		if _, _, err := gitStoreTestChain(ctx, store, passing, worktree, label+" passing", 1+(round+2)%4); err != nil {
			t.Fatal(err)
		}
		if err := store.forget(passing); err != nil {
			t.Fatal(err)
		}
		// the borrower reads with no lock, as status and log do
		for _, oid := range oids {
			if _, _, err := store.read(ctx, oid); err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			fmt.Println("held " + oid.String())
		}
		store.Close()
	}
}

// Four processes writing and reading and two packing and pruning past every age, on one store at once: no registered
// object is ever missing, during or after, and stock git passes what is left.
func TestStoreManyProcesses(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(t.TempDir(), "store.git")
	outs := map[string]*bytes.Buffer{}
	commands := map[string]*exec.Cmd{}
	for _, part := range []string{"writer-1", "writer-2", "writer-3", "writer-4", "upkeep", "upkeep-again"} {
		command := exec.Command(executable, "-test.run=^TestStoreProcess$", "-test.v")
		name, _, _ := strings.Cut(part, "-again")
		command.Env = append(os.Environ(), gitStoreTestPartEnv+"="+name, gitStoreTestDirectoryEnv+"="+directory)
		outs[part] = &bytes.Buffer{}
		command.Stdout, command.Stderr = outs[part], outs[part]
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		commands[part] = command
	}
	held := []EvsGitOid{}
	for part, command := range commands {
		if err := command.Wait(); err != nil {
			t.Errorf("%s: %v\n%s", part, err, outs[part])
		}
		for _, line := range strings.Split(outs[part].String(), "\n") {
			if text, found := strings.CutPrefix(line, "held "); found {
				oid, err := evsGitOidDecodeHex([]byte(text))
				if err != nil {
					t.Fatal(err)
				}
				held = append(held, oid)
			}
		}
	}
	if len(held) < 4*12*5 {
		t.Fatalf("%d objects held, too few to say anything", len(held))
	}
	gitStoreTestHolds(t, directory, DefaultGitSettings(), held, "after every process")
}

// JJ-4: once a drop is executed on this device, no pack and no loose object of the repo's store, nor of a worktree
// registered with it, holds the content it lists; a content a kept version holds too stays, as does another repo's store.
func TestExecutedDropLeavesNoCopyInGit(t *testing.T) {
	ctx := t.Context()
	state := t.TempDir()
	backend, err := NewSidecarOsBackend(state)
	if err != nil {
		t.Fatal(err)
	}
	world := newSearchTestSidecar(t, nil)
	world.sidecar.instance = newInstanceOn(t, backend, newFakeKeyStore())
	if err := world.sidecar.instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := world.sidecar.instance.createKeychain(world.networkId); err != nil {
		t.Fatal(err)
	}
	settings := gitStoreTestSettings(world.clock)
	world.sidecar.settings.Git = settings
	repoId, otherId := NewId(), NewId()
	contents := map[string][]byte{"dropped": []byte("listed by the drop\n"), "shared": []byte("listed, and a kept version's too\n"), "kept": []byte("kept\n")}
	oids := map[string]EvsGitOid{}
	directories := map[Id]string{}
	for _, id := range []Id{repoId, otherId} {
		directory := filepath.Join(EvsGitDirectory(state, world.networkId), evsUrlId(id)+evsLocalBareRepoExtension)
		directories[id] = directory
		store := gitStoreTestOpen(t, directory, settings)
		if _, _, err := gitStoreTestChain(ctx, store, NewId(), t.TempDir(), "history", 4); err != nil {
			t.Fatal(err)
		}
		// some packed by a fetch, one more loose
		for _, names := range [][]string{{"dropped", "shared", "kept", ""}, {"dropped"}} {
			if err := store.lock(ctx, false); err != nil {
				t.Fatal(err)
			}
			writer, err := store.writer()
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range names {
				for at := range 12 {
					content := contents[name]
					if name == "" {
						content = fmt.Appendf(nil, "beside %d\n", at)
					} else if 0 < at {
						break
					}
					oid, err := writer.Write(ctx, evsGitBlobKind, bytes.NewReader(content), int64(len(content)))
					if err != nil {
						t.Fatal(err)
					}
					if name != "" {
						oids[name] = oid
					}
				}
			}
			if err := writer.Finish(ctx); err != nil {
				t.Fatal(err)
			}
			store.release()
		}
	}
	// a worktree with a loose copy of its own, as one from before the store has
	dir := t.TempDir()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	worktree, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Settings: settings, Branch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	if err := worktree.borrowFrom(directories[repoId], dir, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, release, err := worktree.holdStore(ctx); err != nil {
		t.Fatal(err)
	} else {
		release()
	}
	for _, content := range contents {
		own := &gitOsFileSystem{root: fileSystem.(*gitOsFileSystem).root}
		if _, err := newGitObjectStore(own, settings).WriteGitObject(evsGitBlobKind, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := worktree.Close(); err != nil {
		t.Fatal(err)
	}

	shared := sha256.Sum256(contents["shared"])
	drop := &SidecarExecutedDrop{
		RepoId: repoId, RefId: NewId(), DropId: NewId(), NotBefore: world.clock.Now().Add(-time.Hour),
		Versions: []*SidecarDroppedVersion{
			{Path: "a", Version: 1, ContentSha256: sha256.Sum256(contents["dropped"])}, {Path: "b", Version: 1, ContentSha256: shared},
		},
		Live: testDropLive([][]byte{shared[:]}, nil, nil),
	}
	if _, err := world.sidecar.ApplyExecutedDrop(ctx, drop); err != nil {
		t.Fatal(err)
	}
	for where, wantDropped := range map[string]bool{directories[repoId]: false, dir: false, directories[otherId]: true} {
		held := gitStock(t, where, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)")
		for name, oid := range oids {
			if want := name != "dropped" || wantDropped; strings.Contains(held, oid.String()) != want {
				t.Errorf("%s in %s: held %v, want %v", name, filepath.Base(where), !want, want)
			}
		}
		// and no file git reads holds it under another name
		if err := filepath.WalkDir(where, func(name string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(name, ".pack") || filepath.Base(filepath.Dir(name)) != "pack" {
				return err
			}
			if listed := gitStock(t, where, "verify-pack", "-v", strings.TrimSuffix(name, ".pack")+".idx"); !wantDropped && strings.Contains(listed, oids["dropped"].String()) {
				t.Errorf("a pack of %s holds the dropped content", filepath.Base(where))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	gitStoreTestHolds(t, directories[repoId], settings, []EvsGitOid{oids["shared"], oids["kept"]}, "after the drop")
}

// The workspace's cap counts what stands in the workspace alone: a worktree on a store larger than the cap checks out
// under it, and what an agent then writes still counts (§52.2, IC-7).
func TestWorkspaceCapLeavesStoreOut(t *testing.T) {
	ctx := t.Context()
	settings := DefaultGitSettings()
	directory := filepath.Join(t.TempDir(), "store.git")
	workspace := newHarnessTestWorkspace(t, 32*1024)
	host := filepath.Join(workspace.HostPath(), "repo")
	tip, oids, err := gitStoreTestChain(ctx, gitStoreTestOpen(t, directory, settings), NewId(), host, "history", 100)
	if err != nil {
		t.Fatal(err)
	}
	storeByteCount := int64(0)
	if err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err == nil {
			storeByteCount += info.Size()
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fileSystem, closeFileSystem, err := newGitWorkspaceFileSystem(workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	repository, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Settings: settings, Branch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	tainted := 0
	if err := repository.borrowFrom(directory, host, true, func(context.Context) error { tainted += 1; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := repository.objects.Admit(ctx, tip); err != nil {
		t.Fatal(err)
	}
	if err := repository.refs.Set("refs/heads/main", tip); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Reset(ctx, GitResetHard, "HEAD"); err != nil {
		t.Fatalf("the checkout under the cap: %v", err)
	}
	usage, err := workspace.Usage()
	if err != nil {
		t.Fatal(err)
	}
	if tainted == 0 || storeByteCount < 2*workspace.capByteCount || workspace.capByteCount < usage || usage == 0 {
		t.Fatalf("%d taints; %d objects in a store of %d bytes, the workspace counts %d of %d", tainted, len(oids), storeByteCount, usage, workspace.capByteCount)
	}
	if _, err := workspace.WriteFile("repo/large", make([]byte, workspace.capByteCount)); err == nil {
		t.Fatal("a file past the cap was written")
	}
}
