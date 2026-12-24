//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The device's store under the worktrees that borrow it, on evsgit's world and read back by stock git (DESIGN-COMPUTE
// §52.2; CO-181, D-JJ-1, R-JJ-1, R-JJ-6): what many agents of one repo cost a device (JJ-1, JJ-10, JJ-11), that
// a branch forced over on another device takes nothing a worktree stands on (JJ-3), that a worktree from before
// the store gives it its history at its next command that writes (JJ-12), and that a store that was lost has each
// branch's history again after that branch's next fetch.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A world whose bundled device mounts nothing, as a phone and an agent's host mount nothing. adjust changes the devices'
// git settings, nil for the defaults.
func newGitStoreWorld(t *testing.T, adjust func(settings *sidecar.GitSettings)) (*evsgit.World, *evsgit.Device, *evsgit.Device) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := evsgit.DefaultWorldSettings()
	settings.HookCommand = []string{binary, "-test.run=^TestGitHookHelperProcess$", "--"}
	settings.Git = sidecar.DefaultGitSettings()
	if adjust != nil {
		adjust(settings.Git)
	}
	world := evsgit.NewWorld(t, settings)
	return world, world.Device("writer", nil), world.Device("bundled", &evsgit.DeviceSettings{NoLocalTier: true})
}

// The bare repository the run's worktree borrows, as its own file names it.
func (self *gitStoreRun) store() string {
	self.t.Helper()
	content, err := os.ReadFile(filepath.Join(self.dir, ".git/objects/info/alternates"))
	if err != nil {
		self.t.Fatal(err)
	}
	return filepath.Dir(strings.TrimSpace(string(content)))
}

// The bytes of every file under directory.
func gitDirectoryByteCount(t *testing.T, directory string) int64 {
	t.Helper()
	byteCount := int64(0)
	if err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		byteCount += info.Size()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return byteCount
}

// Writes commitCount commits of committer onto dir's HEAD with stock git's fast-import, each changing a line of one of
// fileCount source files, as a repository grows.
func gitGrowHistory(t *testing.T, dir string, committer string, commitCount int, fileCount int) {
	t.Helper()
	random := rand.New(rand.NewPCG(1, 2))
	word := func() string { return strconv.FormatUint(random.Uint64N(1<<24), 36) }
	files := make([][]string, fileCount)
	for at := range files {
		for range 60 {
			files[at] = append(files[at], strings.Join([]string{word(), word(), word(), word(), word(), word()}, " "))
		}
	}
	stream := &bytes.Buffer{}
	write := func(at int) {
		content := strings.Join(files[at], "\n") + "\n"
		fmt.Fprintf(stream, "M 100644 inline src/part%02d/file%03d.txt\ndata %d\n%s\n", at%16, at, len(content), content)
	}
	for at := range commitCount {
		message := fmt.Sprintf("change %d %s", at, word())
		fmt.Fprintf(stream, "commit refs/heads/grown\nmark :%d\ncommitter %s %d +0000\ndata %d\n%s\n", at+1, committer, 1700000000+at*60, len(message), message)
		if at == 0 {
			for file := range files {
				write(file)
			}
			continue
		}
		file := random.IntN(fileCount)
		files[file][random.IntN(len(files[file]))] = word() + " " + word() + " " + word()
		write(file)
	}
	command := exec.Command("git", "fast-import", "--quiet")
	command.Dir, command.Stdin = dir, stream
	command.Env = []string{"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "PATH=" + os.Getenv("PATH")}
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("fast-import: %v: %s", err, out)
	}
}

// Pushes dir's grown branch to main.
func gitPushGrown(t *testing.T, writer *evsgit.Device, commitCount int, fileCount int) string {
	t.Helper()
	dir := writer.Clone()
	committer := strings.TrimSpace(writer.MustGit(dir, "config", "committer.name")) + " <" + strings.TrimSpace(writer.MustGit(dir, "config", "committer.email")) + ">"
	gitGrowHistory(t, dir, committer, commitCount, fileCount)
	writer.MustGit(dir, "checkout", "-q", "-B", "main", "grown")
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	return dir
}

// The bytes of stock git's one pack of all of dir's history, its index beside it.
func gitStockPackedByteCount(t *testing.T, dir string) int64 {
	t.Helper()
	packed := filepath.Join(t.TempDir(), "packed.git")
	gitStock(t, dir, "clone", "-q", "--bare", "--no-local", ".", packed)
	gitStock(t, packed, "gc", "-q", "--prune=now")
	return gitDirectoryByteCount(t, filepath.Join(packed, "objects"))
}

// JJ-1, JJ-10 and JJ-11: five writer agents on a repo of 10,000 commits hold at most 1.2 times one packed clone and
// what they changed, no path that makes a worktree adds a twentieth of the packed history, the store this process
// packed is at most half as large again as git's own packing, and stock git's fsck passes in it and in each worktree.
func TestStoreHoldsManyWorktreesOnce(t *testing.T) {
	commitCount, fileCount := 10000, 400
	if testing.Short() {
		commitCount = 1000
	}
	world, writer, bundled := newGitStoreWorld(t, nil)
	source := gitPushGrown(t, writer, commitCount, fileCount)
	stockByteCount := gitStockPackedByteCount(t, source)

	runs := []*gitStoreRun{}
	for at := range 5 {
		run := newGitStoreRun(t, bundled)
		run.run("clone", gitWorldUrl(world))
		run.write("src/part00/file000.txt", fmt.Sprintf("agent %d\n", at))
		run.run("commit", "-a", "-m", fmt.Sprintf("agent %d", at))
		runs = append(runs, run)
	}
	store := runs[0].store()
	for _, run := range runs {
		if run.store() != store {
			t.Fatalf("one worktree borrows %s, another %s", store, run.store())
		}
	}
	if err := bundled.Client.UpkeepGitStores(t.Context()); err != nil {
		t.Fatal(err)
	}
	storeByteCount := gitDirectoryByteCount(t, filepath.Join(store, "objects"))
	ownByteCount := int64(0)
	for _, run := range runs {
		byteCount := gitDirectoryByteCount(t, filepath.Join(run.dir, ".git"))
		ownByteCount += byteCount
		if stockByteCount/20 < byteCount {
			t.Errorf("a worktree adds %d bytes to a packed history of %d", byteCount, stockByteCount)
		}
		if out := gitStock(t, run.dir, "fsck", "--full", "--strict", "--no-dangling"); strings.TrimSpace(out) != "" {
			t.Errorf("stock git's fsck in a worktree: %s", out)
		}
		if count := strings.TrimSpace(gitStock(t, run.dir, "rev-list", "--count", "HEAD")); count != strconv.Itoa(commitCount+1) {
			t.Errorf("a worktree's history is %s commits", count)
		}
	}
	gitStock(t, store, "fsck", "--full", "--strict", "--no-dangling")
	t.Logf("%d commits: git's own packing %d bytes, the store %d, five worktrees' own %d", commitCount, stockByteCount, storeByteCount, ownByteCount)
	if stockByteCount*3/2 < storeByteCount {
		t.Errorf("the store is %d bytes, git's own packing %d", storeByteCount, stockByteCount)
	}
	if stockByteCount*6/5 < storeByteCount+ownByteCount {
		t.Errorf("five worktrees and the store are %d bytes, one packed clone %d", storeByteCount+ownByteCount, stockByteCount)
	}

	sparse := newGitStoreRun(t, bundled)
	sparse.run("clone", gitWorldUrl(world), "--sparse", "src/part01")
	if sparse.store() != store {
		t.Fatal("a sparse clone borrows another store")
	}
	if byteCount := gitDirectoryByteCount(t, filepath.Join(sparse.dir, ".git")); stockByteCount/20 < byteCount {
		t.Errorf("a sparse clone adds %d bytes to a packed history of %d", byteCount, stockByteCount)
	}
}

// JJ-3: a branch forced over on another device, then a prune with the clock past every age, takes nothing a worktree
// stands on, whether that worktree fetched the new tip or not, and takes what no worktree reaches once those that did
// are gone.
func TestStoreKeepsForcedOverHistory(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Now())
	pruneAge := time.Duration(0)
	world, writer, bundled := newGitStoreWorld(t, func(settings *sidecar.GitSettings) {
		settings.Clock = clock
		settings.StoreLoosePackCount = 4
		pruneAge = settings.StorePruneAge + settings.StorePruneInterval + settings.StoreForgetAge
	})
	dir := writer.Clone()
	base := writer.Commit(dir, "base", map[string]*string{"README": evsgit.Text("base\n")})
	writer.Commit(dir, "taken over", map[string]*string{"gone.txt": evsgit.Text("only the forced-over history holds this\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	over := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "HEAD"))
	blob := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "HEAD:gone.txt"))
	still, moved := newGitStoreRun(t, bundled), newGitStoreRun(t, bundled)
	for _, run := range []*gitStoreRun{still, moved} {
		run.run("clone", gitWorldUrl(world))
	}
	upkeep := func() {
		t.Helper()
		// the first look marks a new store, the second is past every age
		for range 2 {
			if err := bundled.Client.UpkeepGitStores(t.Context()); err != nil {
				t.Fatal(err)
			}
			clock.Advance(pruneAge)
		}
	}
	upkeep()
	writer.MustGit(dir, "reset", "-q", "--hard", strings.TrimSpace(base))
	writer.Commit(dir, "in its place", map[string]*string{"kept.txt": evsgit.Text("kept\n")})
	if out, ok := writer.Push(dir, "--force", "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the forced push: %s", out)
	}
	moved.run("fetch")
	upkeep()
	store := still.store()
	for _, run := range []*gitStoreRun{still, moved} {
		if head := strings.TrimSpace(gitStock(t, run.dir, "rev-parse", "HEAD")); head != over {
			t.Fatalf("a worktree's HEAD is %s, want %s", head, over)
		}
		gitStock(t, run.dir, "fsck", "--full", "--strict", "--no-dangling")
		if content := gitStock(t, run.dir, "cat-file", "blob", blob); content != "only the forced-over history holds this\n" {
			t.Fatalf("the forced-over file reads %q", content)
		}
		if shown := run.run("show", "HEAD:gone.txt").Stdout; shown != "only the forced-over history holds this\n" {
			t.Fatalf("ur git shows the forced-over file as %q", shown)
		}
	}
	for _, run := range []*gitStoreRun{still, moved} {
		if err := os.RemoveAll(run.dir); err != nil {
			t.Fatal(err)
		}
	}
	upkeep()
	if _, err := os.Stat(store); err == nil {
		if held := gitStock(t, store, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"); held != "" {
			t.Fatalf("the store keeps, with no worktree left:\n%s", held)
		}
	}
	last := newGitStoreRun(t, bundled)
	last.run("clone", gitWorldUrl(world))
	gitStock(t, last.dir, "fsck", "--full", "--strict", "--no-dangling")
}

// JJ-12: a worktree cloned before the store, with a commit no push carried, keeps its log and status through its next
// commit, after which what was pushed is in the store alone and what was not is the worktree's own.
func TestStoreTakesAnOlderWorktree(t *testing.T) {
	world, writer, bundled := newGitStoreWorld(t, nil)
	dir := writer.Clone()
	for at := range 4 {
		writer.Commit(dir, fmt.Sprintf("change %d", at), map[string]*string{"a.txt": evsgit.Text(fmt.Sprintf("a %d\n", at)), "dir/b.txt": evsgit.Text(fmt.Sprintf("b %d\n", at))})
	}
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	pushed := strings.Fields(writer.MustGit(dir, "rev-list", "--objects", "--no-object-names", "HEAD"))
	run := newGitStoreRun(t, bundled)
	borrowing := run.connect
	run.connect = func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
		args, err := borrowing(ctx, remote)
		if err == nil {
			args.Directory = ""
		}
		return args, err
	}
	run.run("clone", gitWorldUrl(world))
	run.write("mine.txt", "unpushed\n")
	run.run("add", "mine.txt")
	run.run("commit", "-m", "unpushed")
	own := func() []string {
		t.Helper()
		oids := []string{}
		names, err := filepath.Glob(filepath.Join(run.dir, ".git/objects/??/*"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			oids = append(oids, filepath.Base(filepath.Dir(name))+filepath.Base(name))
		}
		slices.Sort(oids)
		return oids
	}
	if _, err := os.Stat(filepath.Join(run.dir, ".git/objects/info/alternates")); !os.IsNotExist(err) {
		t.Fatalf("the older worktree borrows: %v", err)
	}
	for _, oid := range pushed {
		if !slices.Contains(own(), oid) {
			t.Fatalf("the older worktree lacks %s", oid)
		}
	}
	run.write("later.txt", "not added\n")
	log, status := gitStock(t, run.dir, "log", "--format=%H %s"), run.run("status", "-s").Stdout
	unpushed := strings.Fields(gitStock(t, run.dir, "rev-list", "--objects", "--no-object-names", "HEAD", "--not", "origin/main"))

	run.connect = borrowing
	if after := run.run("log", "--format=%H %s").Stdout; after != log {
		t.Fatalf("the log reads\n%s\nwant\n%s", after, log)
	}
	run.write("mine.txt", "unpushed, again\n")
	run.run("commit", "-a", "-m", "after")
	unpushed = append(unpushed, strings.Fields(gitStock(t, run.dir, "rev-list", "--objects", "--no-object-names", "HEAD", "--not", "HEAD^"))...)
	store := run.store()
	inStore := strings.Fields(gitStock(t, store, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"))
	held := own()
	for _, oid := range pushed {
		if !slices.Contains(inStore, oid) || slices.Contains(held, oid) {
			t.Errorf("%s, pushed: in the store %v, the worktree's own %v", oid, slices.Contains(inStore, oid), slices.Contains(held, oid))
		}
	}
	for _, oid := range unpushed {
		if slices.Contains(inStore, oid) || !slices.Contains(held, oid) {
			t.Errorf("%s, unpushed: in the store %v, the worktree's own %v", oid, slices.Contains(inStore, oid), slices.Contains(held, oid))
		}
	}
	if after := gitStock(t, run.dir, "log", "--format=%H %s"); !strings.HasSuffix(after, "\n"+log) || strings.Count(after, "\n") != strings.Count(log, "\n")+1 {
		t.Fatalf("the log after the commit reads\n%s\nwant one commit over\n%s", after, log)
	}
	if after := run.run("status", "-s").Stdout; after != status {
		t.Fatalf("the status reads %q, want %q", after, status)
	}
	gitStock(t, run.dir, "fsck", "--full", "--strict", "--no-dangling")
	if run.calls != 0 {
		t.Fatal("a member's own untainted history tainted the run")
	}
	if out := run.run("push", "origin", "main"); out.ExitCode != 0 {
		t.Fatal("the push")
	}
	if own := own(); len(own) != 0 {
		t.Errorf("the worktree keeps %v once all is pushed", own)
	}
}

// Q-JJ-8: a clone on a phone holds every commit and tree and the contents its checkout writes, fetches an older one when
// it is first read, and holds everything of a repo the person keeps offline; stock git, which reads no promise, still
// finds the tip whole.
func TestPhoneCloneFetchesOldContentsWhenRead(t *testing.T) {
	world, writer, bundled := newGitStoreWorld(t, nil)
	dir := writer.Clone()
	for at := range 3 {
		writer.Commit(dir, fmt.Sprintf("change %d", at), map[string]*string{"a.txt": evsgit.Text(fmt.Sprintf("a, as change %d left it\n", at))})
	}
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	objects := strings.Fields(writer.MustGit(dir, "rev-list", "--objects", "--no-object-names", "HEAD"))
	old := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "HEAD~2:a.txt"))
	older := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "HEAD~1:a.txt"))
	phone := newGitStoreRun(t, bundled)
	phone.settings.CloneLazy = true
	phone.run("clone", gitWorldUrl(world))
	inStore := func(run *gitStoreRun) []string {
		t.Helper()
		return strings.Fields(gitStock(t, run.store(), "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"))
	}
	held := inStore(phone)
	for _, oid := range objects {
		if want := oid != old && oid != older; slices.Contains(held, oid) != want {
			t.Fatalf("after the clone %s is held %v, want %v", oid, !want, want)
		}
	}
	if content, err := os.ReadFile(filepath.Join(phone.dir, "a.txt")); err != nil || string(content) != "a, as change 2 left it\n" {
		t.Fatalf("the worktree holds %q, %v", content, err)
	}
	if count := strings.Count(phone.run("log", "--format=%H").Stdout, "\n"); count != 3 {
		t.Fatalf("the log is %d commits", count)
	}
	if status := phone.run("status", "-s").Stdout; status != "" {
		t.Fatalf("the status reads %q", status)
	}
	if shown := phone.run("show", "HEAD~2:a.txt").Stdout; shown != "a, as change 0 left it\n" {
		t.Fatalf("the older file reads %q", shown)
	}
	if held := inStore(phone); slices.Contains(held, older) {
		t.Fatal("reading one older file fetched another")
	}
	if phone.calls != 0 {
		t.Fatal("a member's own untainted history tainted the run")
	}

	if err := bundled.Client.SetCacheKeepOffline(world.RepoId(), true); err != nil {
		t.Fatal(err)
	}
	kept := newGitStoreRun(t, bundled)
	kept.settings.CloneLazy = true
	kept.run("clone", gitWorldUrl(world))
	held = inStore(kept)
	for _, oid := range objects {
		if !slices.Contains(held, oid) {
			t.Fatalf("a repo kept offline lacks %s", oid)
		}
	}
}

// A device's clock that counts its mount's rounds: the sync engine sets its resync's timer again in each, and ends each
// with a look of the upkeep. A test that waits for the upkeep's work is bounded by rounds, whatever a round takes here.
type gitMountRounds struct {
	sidecar.Clock
	resyncInterval time.Duration
	count          atomic.Int64
}

// More rounds than any upkeep needs: one that finds the store in use leaves it to the next.
const gitMountRoundMaxCount = 500

// Counts the rounds of a device made with settings.
func newGitMountRounds(settings *sidecar.EvsSettings) *gitMountRounds {
	return &gitMountRounds{Clock: sidecar.RealClock{}, resyncInterval: settings.SyncResyncInterval}
}

// See sidecar.Clock.
func (self *gitMountRounds) After(timeout time.Duration) <-chan time.Time {
	if timeout == self.resyncInterval {
		self.count.Add(1)
	}
	return self.Clock.After(timeout)
}

// A mount's bare repository is the store of its repo, and its sync engine's upkeep keeps what a worktree that borrows it
// stands on: once every object is past the prune's age, what nothing reaches is gone and the history a branch forced
// over is not, since the worktree is on it.
func TestMountUpkeepKeepsItsBorrowers(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := evsgit.DefaultWorldSettings()
	settings.HookCommand = []string{binary, "-test.run=^TestGitHookHelperProcess$", "--"}
	world := evsgit.NewWorld(t, settings)
	tight := sidecar.DefaultEvsSettings()
	tight.GcMinInterval, tight.GcPruneAge = time.Nanosecond, time.Hour
	tight.GcLooseObjectCount, tight.GcPackCount = 1, 1
	// the engine looks after each round, so the rounds come without end
	tight.SyncResyncInterval = 20 * time.Millisecond
	rounds := newGitMountRounds(tight)
	writer, bundled := world.Device("writer", nil), world.Device("bundled", &evsgit.DeviceSettings{Client: tight, Clock: rounds})
	dir := writer.Clone()
	base := writer.Commit(dir, "base", map[string]*string{"README": evsgit.Text("base\n")})
	over := writer.Commit(dir, "taken over", map[string]*string{"gone.txt": evsgit.Text("only the forced-over history holds this\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	run := newGitStoreRun(t, bundled)
	run.run("clone", gitWorldUrl(world))
	if store, err := filepath.EvalSymlinks(run.store()); err != nil || gitWorldRealPath(t, bundled.Mount.BareDir) != store {
		t.Fatalf("the worktree borrows %s, the mount is at %s: %v", store, bundled.Mount.BareDir, err)
	}
	writer.MustGit(dir, "reset", "-q", "--hard", base)
	for at := range 3 {
		writer.Commit(dir, fmt.Sprintf("in its place %d", at), map[string]*string{"kept.txt": evsgit.Text(fmt.Sprintf("kept %d\n", at))})
		if out, ok := writer.Push(dir, "--force", "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("the forced push: %s", out)
		}
		if err := bundled.Replay("main"); err != nil {
			t.Fatal(err)
		}
	}
	objects := filepath.Join(bundled.Mount.BareDir, "objects")
	old := time.Now().Add(-2 * tight.GcPruneAge)
	strays := []string{}
	aged := int64(0)
	for at := 0; ; at += 1 {
		if at%8 == 0 {
			// two objects nothing reaches, past the count that has the engine look
			for _, name := range []string{"one", "other"} {
				stray := filepath.Join(t.TempDir(), name)
				if err := os.WriteFile(stray, []byte(fmt.Sprintf("%s stray %d", name, at)), 0o600); err != nil {
					t.Fatal(err)
				}
				strays = append(strays, strings.TrimSpace(gitStock(t, bundled.Mount.BareDir, "hash-object", "-w", stray)))
			}
		}
		if err := filepath.WalkDir(objects, func(name string, entry fs.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				err = os.Chtimes(name, old, old)
			}
			if errors.Is(err, fs.ErrNotExist) {
				// packed or pruned meanwhile
				return nil
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if at == 0 {
			aged = rounds.count.Load()
		}
		held := gitStock(t, bundled.Mount.BareDir, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)")
		if !slices.ContainsFunc(strays, func(stray string) bool { return strings.Contains(held, stray) }) {
			break
		}
		if count := rounds.count.Load() - aged; gitMountRoundMaxCount < count {
			t.Fatalf("the mount's upkeep pruned nothing of what nothing reaches in %d rounds", count)
		}
	}
	gitStock(t, bundled.Mount.BareDir, "fsck", "--full", "--strict", "--no-dangling")
	gitStock(t, run.dir, "fsck", "--full", "--strict", "--no-dangling")
	if head := strings.TrimSpace(gitStock(t, run.dir, "rev-parse", "HEAD")); head != over {
		t.Fatalf("the worktree's HEAD is %s, want %s", head, over)
	}
	if shown := run.run("show", "HEAD:gone.txt").Stdout; shown != "only the forced-over history holds this\n" {
		t.Fatalf("ur git shows the forced-over file as %q", shown)
	}
}

// A mount whose packs are few, but as large as a clone's, has them joined by its next look: the default count of packs
// is never passed here.
func TestMountJoinsLargePacks(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := evsgit.DefaultWorldSettings()
	settings.HookCommand = []string{binary, "-test.run=^TestGitHookHelperProcess$", "--"}
	settings.Git = sidecar.DefaultGitSettings()
	settings.Git.StoreJoinByteCount = 1
	world := evsgit.NewWorld(t, settings)
	quick := sidecar.DefaultEvsSettings()
	quick.GcMinInterval, quick.SyncResyncInterval = time.Nanosecond, 20*time.Millisecond
	rounds := newGitMountRounds(quick)
	writer, reader := world.Device("writer", nil), world.Device("reader", &evsgit.DeviceSettings{Client: quick, Clock: rounds})
	dir, tip := writer.Clone(), ""
	for at := range 4 {
		tip = writer.Commit(dir, fmt.Sprintf("commit %d", at), map[string]*string{"file.txt": evsgit.Text(fmt.Sprintf("version %d\n", at))})
		if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("the push: %s", out)
		}
		if err := reader.Replay("main"); err != nil {
			t.Fatal(err)
		}
	}
	for replayed := rounds.count.Load(); ; {
		held := gitStock(t, reader.Mount.BareDir, "count-objects", "-v")
		if strings.Contains(held, "\npacks: 1\n") {
			break
		}
		if count := rounds.count.Load() - replayed; gitMountRoundMaxCount < count {
			t.Fatalf("the packs were not joined in %d rounds:\n%s", count, held)
		}
	}
	gitStock(t, reader.Mount.BareDir, "fsck", "--full", "--strict", "--no-dangling")
	if count := strings.TrimSpace(gitStock(t, reader.Mount.BareDir, "rev-list", "--count", tip)); count != "4" {
		t.Fatalf("%s commits stand", count)
	}
}

// A path with every link in it followed.
func gitWorldRealPath(t *testing.T, name string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(name)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// A worktree's file system on a disk with room for a number of writes more, a file made being one of them.
type gitFullDiskFileSystem struct {
	sidecar.GitFileSystem
	writeCount int
}

// The full disk's answer once the room is used up, naming the path as a system does.
func (self *gitFullDiskFileSystem) take(name string) error {
	if self.writeCount == 0 {
		return &fs.PathError{Op: "write", Path: "/a/path/of/this/host/" + name, Err: syscall.ENOSPC}
	}
	self.writeCount -= 1
	return nil
}

// See sidecar.GitFileSystem.
func (self *gitFullDiskFileSystem) Create(name string, perm fs.FileMode, exclusive bool) (sidecar.GitFile, error) {
	if err := self.take(name); err != nil {
		return nil, err
	}
	file, err := self.GitFileSystem.Create(name, perm, exclusive)
	if err != nil {
		return nil, err
	}
	return &gitFullDiskFile{GitFile: file, disk: self, name: name}, nil
}

// A file of a gitFullDiskFileSystem.
type gitFullDiskFile struct {
	sidecar.GitFile
	disk *gitFullDiskFileSystem
	name string
}

// See io.Writer.
func (self *gitFullDiskFile) Write(p []byte) (int, error) {
	if err := self.disk.take(self.name); err != nil {
		return 0, err
	}
	return self.GitFile.Write(p)
}

// A clone or a fetch a full disk stops at any of its worktree's writes says so in one sentence that names no path. A
// clone leaves its directory empty. A fetch says that nothing was added only while no branch of origin's has moved, and
// the same command stands whole once there is room.
func TestFullDiskIsSaidPlainly(t *testing.T) {
	const fullDisk = "fatal: the disk is full: nothing was added; free some space and run the command again\n"
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	push := func(content string) {
		t.Helper()
		for _, branch := range []string{"main", "other"} {
			writer.Commit(dir, content+" for "+branch, map[string]*string{branch + ".txt": evsgit.Text(content + "\n")})
			if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/"+branch); !ok {
				t.Fatalf("the push: %s", out)
			}
		}
	}
	push("one")

	stoppedCount := 0
	for writeCount := 0; ; writeCount += 1 + writeCount/8 {
		run := newGitStoreRun(t, bundled)
		run.fileSystem = &gitFullDiskFileSystem{GitFileSystem: run.fileSystem, writeCount: writeCount}
		result := run.try("clone", gitWorldUrl(world))
		if result.ExitCode == 0 {
			break
		}
		stoppedCount += 1
		if result.ExitCode != 128 || !strings.HasSuffix(result.Stderr, "...\n"+fullDisk) {
			t.Fatalf("a clone with room for %d writes: %d: %s", writeCount, result.ExitCode, result.Stderr)
		}
		if entries, err := os.ReadDir(run.dir); err != nil || len(entries) != 0 {
			t.Fatalf("a clone with room for %d writes left %v: %v", writeCount, entries, err)
		}
	}
	cloneCount := stoppedCount
	if cloneCount < 10 {
		t.Fatalf("%d clones stopped, too few to say anything", cloneCount)
	}

	fetching := newGitStoreRun(t, bundled)
	fetching.run("clone", gitWorldUrl(world))
	fetching.run("fetch", "origin", "main", "other")
	disk := &gitFullDiskFileSystem{GitFileSystem: fetching.fileSystem}
	fetching.fileSystem = disk
	tips := func() string {
		t.Helper()
		return gitStock(t, fetching.dir, "for-each-ref", "--format=%(refname) %(objectname)", "refs/remotes/origin")
	}
	stoppedCount, partCount := 0, 0
	for round := 0; ; round += 1 {
		push(fmt.Sprintf("round %d", round))
		before := tips()
		disk.writeCount = round
		result := fetching.try("fetch", "origin", "main", "other")
		disk.writeCount = 1 << 20
		if result.ExitCode == 0 {
			break
		}
		stoppedCount += 1
		moved := tips() != before
		if moved {
			partCount += 1
		}
		if result.ExitCode != 128 || moved == (result.Stderr == fullDisk) {
			t.Fatalf("a fetch with room for %d writes, a branch moved %t: %d: %s", round, moved, result.ExitCode, result.Stderr)
		}
		fetching.run("fetch", "origin", "main", "other")
		for _, branch := range []string{"main", "other"} {
			want := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "refs/remotes/origin/"+branch))
			if got := strings.TrimSpace(gitStock(t, fetching.dir, "rev-parse", "refs/remotes/origin/"+branch)); got != want {
				t.Fatalf("origin/%s reads %s after round %d, and %s was pushed", branch, got, round, want)
			}
		}
	}
	if stoppedCount < 4 || partCount == 0 {
		t.Fatalf("%d fetches stopped, %d with a branch moved, too few to say anything", stoppedCount, partCount)
	}
	gitStock(t, fetching.dir, "fsck", "--full", "--strict", "--no-dangling")

	// a push stands where only the move of its history to the store meets the full disk, which one line says
	const notMoved = "warning: this worktree's history was not moved to the device's store: "
	warnedCount := 0
	fetching.run("merge", "origin/main")
	for writeCount := 0; ; writeCount += 1 {
		fetching.write("mine.txt", fmt.Sprintf("mine %d\n", writeCount))
		fetching.run("add", "mine.txt")
		fetching.run("commit", "-m", "mine")
		disk.writeCount = writeCount
		result := fetching.try("push")
		disk.writeCount = 1 << 20
		warned := strings.Contains(result.Stderr, notMoved)
		if result.ExitCode == 0 && !warned {
			break
		}
		if warned {
			warnedCount += 1
			if result.ExitCode != 0 || !strings.HasSuffix(result.Stderr, notMoved+"the disk is full\n") {
				t.Fatalf("a push with room for %d writes: %d: %s", writeCount, result.ExitCode, result.Stderr)
			}
		}
		fetching.run("push")
	}
	if warnedCount == 0 {
		t.Fatal("no push met the full disk after it stood")
	}
	gitStock(t, fetching.dir, "fsck", "--full", "--strict", "--no-dangling")
	t.Logf("%d clones and %d fetches stopped, %d with a branch moved, %d pushes warned", cloneCount, stoppedCount, partCount, warnedCount)
}

// Whether stock git reads everything rev reaches in the worktree.
func gitStockWhole(t *testing.T, dir string, rev string) bool {
	t.Helper()
	command := exec.Command("git", "rev-list", "--objects", "--quiet", rev)
	command.Dir = dir
	command.Env = []string{"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	out, err := command.CombinedOutput()
	if err != nil {
		t.Logf("git rev-list --objects %s: %v: %s", rev, err, bytes.TrimSpace(out))
	}
	return err == nil
}

// A store that was lost and made anew lacks what its worktrees fetched before. Each branch's history comes back with
// the next fetch of that branch, whatever ran in between: a command that fetches nothing, a fetch that failed after it
// had taken the store, or a fetch of another branch. Until it does, the store's upkeep goes on, and keeps what the
// worktree has.
func TestStoreMadeAnewIsFilledByEachBranchsNextFetch(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Now())
	pruneAge := time.Duration(0)
	world, writer, bundled := newGitStoreWorld(t, func(settings *sidecar.GitSettings) {
		settings.Clock = clock
		settings.StoreLoosePackCount = 4
		pruneAge = settings.StorePruneAge + settings.StorePruneInterval
	})
	dir := writer.Clone()
	push := func(branch string, count int) {
		t.Helper()
		for at := range count {
			name := fmt.Sprintf("%s-%d.txt", branch, at)
			writer.Commit(dir, name, map[string]*string{name: evsgit.Text(name + "\n")})
		}
		if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/"+branch); !ok {
			t.Fatalf("the push: %s", out)
		}
	}
	push("main", 3)
	push("side", 2)
	upkeep := func(t *testing.T, when string) {
		t.Helper()
		// the first look marks a new store, the second is past every age
		for range 2 {
			if err := bundled.Client.UpkeepGitStores(t.Context()); err != nil {
				t.Errorf("the upkeep %s: %v", when, err)
			}
			clock.Advance(pruneAge)
		}
	}
	for _, test := range []struct {
		name string
		// What the worktree runs between the loss and its fetch of main.
		between func(t *testing.T, run *gitStoreRun)
	}{
		{"straight away", func(t *testing.T, run *gitStoreRun) {}},
		{"after a command that fetches nothing", func(t *testing.T, run *gitStoreRun) {
			run.write("mine.txt", "not pushed\n")
			run.run("add", "mine.txt")
		}},
		{"after a fetch that failed", func(t *testing.T, run *gitStoreRun) {
			// the device's own pushes taint nobody, so this once none is trusted
			connect := run.connect
			run.connect = func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
				args, err := connect(ctx, remote)
				if err == nil {
					args.Trust = func(context.Context, sidecar.Id, *sidecar.EvsPushProvenance) bool { return false }
				}
				return args, err
			}
			run.taintErr = errors.New("the run's taint could not be kept")
			if result := run.try("fetch"); result.ExitCode == 0 || run.calls == 0 {
				t.Fatalf("a fetch whose taint was not kept: %d, %d taints", result.ExitCode, run.calls)
			}
			run.connect, run.taintErr = connect, nil
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			run := newGitStoreRun(t, bundled)
			run.run("clone", gitWorldUrl(world))
			run.run("fetch", "origin", "side")
			if err := os.RemoveAll(run.store()); err != nil {
				t.Fatal(err)
			}
			test.between(t, run)
			upkeep(t, "before the fetch")
			run.run("fetch", "origin", "main")
			if !gitStockWhole(t, run.dir, "HEAD") || !gitStockWhole(t, run.dir, "refs/remotes/origin/main") {
				t.Error("the branch that was fetched is not whole")
			}
			run.run("log", "--oneline")
			upkeep(t, "between the two branches' fetches")
			run.run("fetch", "origin", "side")
			if !gitStockWhole(t, run.dir, "refs/remotes/origin/side") {
				t.Fatal("the branch that was fetched second is not whole")
			}
			gitStock(t, run.dir, "fsck", "--full", "--strict", "--no-dangling")
			run.run("commit", "--allow-empty", "-m", "on whole history")
			run.run("switch", "side")
			upkeep(t, "after both")
			gitStock(t, run.dir, "fsck", "--full", "--strict", "--no-dangling")
			if err := os.RemoveAll(run.dir); err != nil {
				t.Fatal(err)
			}
		})
	}
}
