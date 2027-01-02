//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A device's directory for one outside repository's worktrees and store, over a test host.
type testGitHostDevice struct {
	t        *testing.T
	world    *testGitHostWorld
	source   *testGitHostSource
	settings *GitSettings
	root     string
	// how often a worktree was marked, and the run tainted for an object no history reaches
	markCount  int
	taintCount int
	// the host's default branch as the last push made was told it
	defaultRef string
	// what lets go of each folder fileSystem opened
	closes []func() error
}

func newTestGitHostDevice(t *testing.T, lazy bool) *testGitHostDevice {
	t.Helper()
	settings := DefaultGitSettings()
	settings.CloneLazy = lazy
	return &testGitHostDevice{t: t, world: newTestGitHostWorld(t, "acme/app.git"), source: newTestGitHostSource(t), settings: settings, root: t.TempDir()}
}

// The host's repository.
func (self *testGitHostDevice) hosted() string {
	return filepath.Join(self.world.server.root, "acme/app.git")
}

// Puts what the source has on the host.
func (self *testGitHostDevice) publish(refs ...string) {
	self.t.Helper()
	gitStock(self.t, self.hosted(), append([]string{"fetch", "-q", self.source.dir}, refs...)...)
}

func (self *testGitHostDevice) args(name string) *GitHostRemoteArgs {
	open := *self.world.args
	open.Address = "git@code.example:acme/app.git"
	return &GitHostRemoteArgs{
		open: open, name: "code.example/acme/app", read: func() ([]string, error) { return self.world.run.opened, nil }, place: &gitStoreOsPlace{directory: filepath.Join(self.root, "stores", gitHostStoreName("code.example/acme/app")+".git")},
		directory: filepath.Join(self.root, name), temporary: true,
		permit: func(context.Context) error { return nil },
		mark:   func() error { self.markCount += 1; return nil },
		taint:  func(context.Context) error { self.taintCount += 1; return nil },
	}
}

func (self *testGitHostDevice) fileSystem(name string) GitFileSystem {
	self.t.Helper()
	dir := filepath.Join(self.root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		self.t.Fatal(err)
	}
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	self.closes = append(self.closes, closeFileSystem)
	self.t.Cleanup(self.release)
	return fileSystem
}

// Lets go of the worktrees' folders, as a command does at its end: Windows neither moves nor removes an open one.
func (self *testGitHostDevice) release() {
	for _, closeFileSystem := range self.closes {
		closeFileSystem()
	}
	self.closes = nil
}

// Clones into a worktree called name.
func (self *testGitHostDevice) clone(name string, branch string) (*GitRepository, *GitCloneResult, error) {
	self.t.Helper()
	return GitClone(context.Background(), &GitCloneArgs{
		Url: "git@code.example:acme/app.git", FileSystem: self.fileSystem(name), Settings: self.settings, Branch: branch, Host: self.args(name),
	})
}

// Opens a worktree again, connected, as the next command does.
func (self *testGitHostDevice) open(name string) *GitRepository {
	self.t.Helper()
	repository, err := OpenGitRepository(context.Background(), &GitOpenArgs{FileSystem: self.fileSystem(name), Settings: self.settings})
	if err != nil {
		self.t.Fatal(err)
	}
	if err := repository.ConnectHost(self.args(name)); err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(func() { repository.Close() })
	return repository
}

func (self *testGitHostDevice) read(name string, file string) string {
	self.t.Helper()
	content, err := os.ReadFile(filepath.Join(self.root, name, file))
	if err != nil {
		self.t.Fatal(err)
	}
	return string(content)
}

// Two agents that share a workspace clone one repository into one folder at once: the second is refused and takes nothing
// from the first, whose clone ends whole.
func TestGitHostCloneIntoAFolderBeingCloned(t *testing.T) {
	device := newTestGitHostDevice(t, false)
	device.source.write("README.md", "one\n")
	device.source.commit("First")
	device.publish("main:main")
	args, askedCount := device.args("work"), 0
	args.permit = func(context.Context) error {
		askedCount += 1
		if _, err := os.Lstat(filepath.Join(device.root, "work", ".git")); err != nil {
			t.Errorf("the first has begun nothing: %v", err)
		}
		if _, _, err := device.clone("work", ""); err != errGitCloneBusy {
			t.Errorf("the second came to %v", err)
		}
		return nil
	}
	repository, _, err := GitClone(context.Background(), &GitCloneArgs{
		Url: "git@code.example:acme/app.git", FileSystem: device.fileSystem("work"), Settings: device.settings, Host: args,
	})
	if err != nil {
		t.Fatal(err)
	}
	repository.Close()
	if askedCount == 0 {
		t.Error("nothing ran beside the first")
	}
	if content := device.read("work", "README.md"); content != "one\n" {
		t.Errorf("the first's file holds %q", content)
	}
	if status := gitStock(t, filepath.Join(device.root, "work"), "status", "--porcelain"); status != "" {
		t.Errorf("the first's status: %q", status)
	}
}

// A clone is stock git's own: its history, its files, its status clean, its branch the host's first with the remote's
// behind it. Without the old versions of files where the device leaves them out, and with them where it doesn't.
func TestGitHostClone(t *testing.T) {
	for _, lazy := range []bool{true, false} {
		device := newTestGitHostDevice(t, lazy)
		gitStock(t, device.hosted(), "config", "uploadpack.allowFilter", "true")
		device.source.write("README.md", "one\n")
		device.source.write("docs/plan.md", "plan\n")
		device.source.commit("First")
		device.source.write("README.md", "two\n")
		second := device.source.commit("Second")
		device.publish("main:main")
		repository, result, err := device.clone("work", "")
		if err != nil {
			t.Fatal(err)
		}
		if result.Branch != "main" || result.Tip == nil || result.Tip.String() != second || !result.Fetch.Tainted || device.markCount != 1 || len(device.world.run.opened) != 1 {
			t.Fatalf("lazy %v: %+v, marked %d times, opened %q", lazy, result, device.markCount, device.world.run.opened)
		}
		if device.read("work", "README.md") != "two\n" || device.read("work", "docs/plan.md") != "plan\n" {
			t.Errorf("lazy %v: another checkout", lazy)
		}
		if err := repository.Close(); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(device.root, "work")
		if log := gitStock(t, dir, "log", "--format=%H", "origin/main"); strings.TrimSpace(log) != second+"\n"+strings.TrimSpace(gitStock(t, device.source.dir, "rev-parse", "HEAD~1")) {
			t.Errorf("lazy %v: %q", lazy, log)
		}
		if status := gitStock(t, dir, "status", "--porcelain", "--branch"); status != "## main...origin/main\n" {
			t.Errorf("lazy %v: %q", lazy, status)
		}
		old := strings.TrimSpace(gitStock(t, device.source.dir, "rev-parse", "HEAD~1:README.md"))
		oid, err := evsGitOidDecodeHex([]byte(old))
		if err != nil {
			t.Fatal(err)
		}
		again := device.open("work")
		if again.objects.Promised(oid) != lazy {
			t.Errorf("lazy %v: the old version of a file is promised: %v", lazy, again.objects.Promised(oid))
		}
		// read when it is needed
		if _, content, err := again.objects.ReadGitObject(context.Background(), oid); err != nil || string(content) != "one\n" {
			t.Errorf("lazy %v: %q, %v", lazy, content, err)
		}
		if again.objects.Promised(oid) || !again.objects.here(oid) {
			t.Errorf("lazy %v: a file that was read isn't kept", lazy)
		}
		gitStock(t, dir, "fsck", "--strict")
	}
}

// A fetch brings what is new, moves the remote's branch and nothing else, and one that rewrote its history too. A
// second worktree of the same repository starts on what is here.
func TestGitHostFetchInto(t *testing.T) {
	device := newTestGitHostDevice(t, false)
	device.source.write("README.md", "one\n")
	first := device.source.commit("First")
	device.publish("main:main")
	repository, _, err := device.clone("work", "main")
	if err != nil {
		t.Fatal(err)
	}
	repository.Close()
	device.source.write("README.md", "two\n")
	second := device.source.commit("Second")
	device.publish("main:main", "main:feature")
	fetch := func(branches []string, want string) {
		t.Helper()
		repository := device.open("work")
		defer repository.Close()
		result, err := repository.Fetch(context.Background(), branches)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Refs) != 1 || result.Refs[0].Tip.String() != want {
			t.Errorf("%+v", result.Refs)
		}
		if head := strings.TrimSpace(gitStock(t, filepath.Join(device.root, "work"), "rev-parse", "main")); head != first {
			t.Errorf("the worktree's own branch moved to %s", head)
		}
	}
	fetch(nil, second)
	fetch(nil, second)
	gitStock(t, device.source.dir, "reset", "-q", "--hard", first)
	device.source.write("README.md", "another\n")
	rewritten := device.source.commit("Another second")
	device.publish("+main:main")
	fetch([]string{"main"}, rewritten)
	fetch([]string{"feature"}, second)
	beside, _, err := device.clone("beside", "feature")
	if err != nil {
		t.Fatal(err)
	}
	beside.Close()
	if device.read("beside", "README.md") != "two\n" {
		t.Error("another checkout")
	}
	repository = device.open("work")
	if _, err := repository.Fetch(context.Background(), []string{"nowhere"}); !errors.Is(err, ErrGitHostNoRef) {
		t.Error(err)
	}
}

// A clone that fails leaves neither a worktree nor a ref, whatever stopped it, and the next one works.
func TestGitHostCloneFails(t *testing.T) {
	device := newTestGitHostDevice(t, false)
	device.source.write("noise", strings.Repeat("0123456789abcdef", 512))
	device.source.commit("First")
	device.publish("main:main")
	settings := device.world.args.Settings
	for _, vector := range []struct {
		name  string
		spoil func(settings *GitHostSettings)
		err   error
	}{
		{name: "too big a transfer", spoil: func(settings *GitHostSettings) { settings.TransferByteCount = 50 }, err: ErrGitHostTooBig},
		{name: "too many objects", spoil: func(settings *GitHostSettings) { settings.PackObjectCount = 1 }, err: ErrGitPackTooBig},
		{name: "too many names", spoil: func(settings *GitHostSettings) { settings.NamedObjectCount = 1 }, err: ErrGitPackTooBig},
		{name: "too much work", spoil: func(settings *GitHostSettings) { settings.PackWorkByteCount = 10 }, err: ErrGitPackTooBig},
	} {
		broken := *settings
		vector.spoil(&broken)
		device.world.args.Settings = &broken
		if _, _, err := device.clone("work", ""); !errors.Is(err, vector.err) {
			t.Errorf("%s: %v", vector.name, err)
		}
		entries, err := os.ReadDir(filepath.Join(device.root, "work"))
		if err != nil || len(entries) != 0 {
			t.Errorf("%s: %d files left, %v", vector.name, len(entries), err)
		}
		if err := filepath.WalkDir(filepath.Join(device.root, "stores"), func(path string, entry fs.DirEntry, err error) error {
			if err == nil && !entry.IsDir() && strings.HasPrefix(entry.Name(), gitStoreTempPrefix) {
				t.Errorf("%s: %s is left", vector.name, entry.Name())
			}
			return err
		}); err != nil {
			t.Error(err)
		}
	}
	device.world.args.Settings = settings
	if _, _, err := device.clone("work", "nowhere"); !errors.Is(err, ErrGitHostNoRef) {
		t.Error(err)
	}
	repository, _, err := device.clone("work", "")
	if err != nil {
		t.Fatal(err)
	}
	repository.Close()
}

// A repository with nothing in it clones to a branch with no commit.
func TestGitHostCloneEmpty(t *testing.T) {
	device := newTestGitHostDevice(t, true)
	repository, result, err := device.clone("work", "")
	if err != nil || result.Tip != nil || result.Branch != "main" {
		t.Fatalf("%+v, %v", result, err)
	}
	repository.Close()
}

// What a pack may not say of itself, whatever its trailer: each refused whole, with nothing in the store after it.
func TestGitStoreTakeHostPackRefusals(t *testing.T) {
	blob := testGitPackEntry(evsGitPackBlob, 5, nil, []byte("hello"))
	blobOid := evsGitObjectOid(evsGitBlobKind, []byte("hello"))
	tree := append([]byte("100644 a\x00"), blobOid[:]...)
	treeOid := evsGitObjectOid(evsGitTreeKind, tree)
	commitOf := func(tree EvsGitOid, parents ...EvsGitOid) []byte {
		text := "tree " + tree.String() + "\n"
		for _, parent := range parents {
			text += "parent " + parent.String() + "\n"
		}
		return []byte(text + "author A <a@people.example> 1 +0000\ncommitter A <a@people.example> 1 +0000\n\nFirst\n")
	}
	entry := func(packType byte, content []byte) []byte {
		return testGitPackEntry(packType, int64(len(content)), nil, content)
	}
	commit := commitOf(treeOid)
	commitOid := evsGitObjectOid(evsGitCommitKind, commit)
	asDirectory := append([]byte("40000 a\x00"), blobOid[:]...)
	elsewhere := EvsGitOid{0x77}
	settings := DefaultGitSettings()
	for _, vector := range []struct {
		name    string
		entries [][]byte
		asked   EvsGitOid
		files   bool
		without bool
		left    int
		err     error
	}{
		{name: "whole", entries: [][]byte{entry(evsGitPackCommit, commit), entry(evsGitPackTree, tree), blob}, asked: commitOid, files: false, without: false, left: 0, err: nil},
		{name: "without its files", entries: [][]byte{entry(evsGitPackCommit, commit), entry(evsGitPackTree, tree)}, asked: commitOid, files: false, without: true, left: 1, err: nil},
		{name: "a file", entries: [][]byte{blob}, asked: blobOid, files: true, without: false, left: 0, err: nil},
		{name: "a file missing", entries: [][]byte{entry(evsGitPackCommit, commit), entry(evsGitPackTree, tree)}, asked: commitOid, files: false, without: false, left: 0, err: ErrGitPackCorrupt},
		{name: "a tree missing", entries: [][]byte{entry(evsGitPackCommit, commit)}, asked: commitOid, files: false, without: true, left: 0, err: ErrGitPackCorrupt},
		{name: "a parent missing", entries: [][]byte{entry(evsGitPackCommit, commitOf(treeOid, elsewhere)), entry(evsGitPackTree, tree), blob},
			asked: evsGitObjectOid(evsGitCommitKind, commitOf(treeOid, elsewhere)), files: false, without: true, left: 0, err: ErrGitPackCorrupt},
		{name: "another than was asked for", entries: [][]byte{blob}, asked: commitOid, files: false, without: true, left: 0, err: ErrGitPackCorrupt},
		{name: "a file for a commit", entries: [][]byte{blob}, asked: blobOid, files: false, without: true, left: 0, err: ErrGitPackCorrupt},
		{name: "a commit for a file", entries: [][]byte{entry(evsGitPackCommit, commit), entry(evsGitPackTree, tree), blob}, asked: commitOid, files: true, without: false, left: 0, err: ErrGitPackCorrupt},
		{name: "a file named as a folder", entries: [][]byte{entry(evsGitPackTree, asDirectory), blob, entry(evsGitPackCommit, commitOf(evsGitObjectOid(evsGitTreeKind, asDirectory)))},
			asked: evsGitObjectOid(evsGitCommitKind, commitOf(evsGitObjectOid(evsGitTreeKind, asDirectory))), files: false, without: true, left: 0, err: ErrGitPackCorrupt},
		{name: "a commit that doesn't read", entries: [][]byte{entry(evsGitPackCommit, []byte("tree of nothing"))}, asked: evsGitObjectOid(evsGitCommitKind, []byte("tree of nothing")), files: false, without: true, left: 0, err: ErrGitPackCorrupt},
	} {
		store, err := openGitStore(filepath.Join(t.TempDir(), "store.git"), settings)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.lock(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		pack := testGitPack(uint32(len(vector.entries)), vector.entries...)
		taken, err := store.takeHostPack(context.Background(), DefaultGitHostSettings(), strings.NewReader(string(pack)),
			&gitHostFetched{Oids: []EvsGitOid{vector.asked}, Files: vector.files, WithoutFiles: vector.without})
		if vector.err == nil {
			if err != nil || len(taken.files) != vector.left {
				t.Errorf("%s: %+v, %v", vector.name, taken, err)
			}
		} else if !errors.Is(err, vector.err) {
			t.Errorf("%s: %v", vector.name, err)
		}
		if held, heldErr := store.has(vector.asked); heldErr != nil || held != (vector.err == nil) {
			t.Errorf("%s: it stands: %v, %v", vector.name, held, heldErr)
		}
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}
}

// An outside repository's history leaves the device with its last worktree, whole, and not before: one that stands
// keeps it, and so does a command that holds the store. A later clone fetches it again.
func TestGitHostStoreLeavesWithItsLastWorktree(t *testing.T) {
	ctx := context.Background()
	for _, look := range []struct {
		name string
		run  func(client *EvsClient) error
	}{
		{name: "the client's start", run: func(client *EvsClient) error { client.sweepGitStores(ctx); return nil }},
		{name: "an upkeep", run: func(client *EvsClient) error { return client.UpkeepGitStores(ctx) }},
	} {
		device := newTestGitHostDevice(t, false)
		device.source.write("README.md", "one\n")
		device.source.commit("First")
		device.publish("main:main")
		for _, name := range []string{"work", "beside"} {
			repository, _, err := device.clone(name, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := repository.Close(); err != nil {
				t.Fatal(err)
			}
		}
		device.release()
		stores := filepath.Join(device.root, "stores")
		store := filepath.Join(stores, gitHostStoreName("code.example/acme/app")+".git")
		// a fetch that was cut off left this
		if err := os.WriteFile(filepath.Join(store, "objects/pack/tmp_pack_stock"), []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
		client := &EvsClient{args: &EvsClientArgs{GitDirectory: stores, Git: device.settings}, settings: &EvsSettings{}}
		held := func() int {
			t.Helper()
			count := 0
			if err := filepath.WalkDir(filepath.Join(store, "objects"), func(_ string, entry fs.DirEntry, err error) error {
				if err == nil && !entry.IsDir() {
					count += 1
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return count
		}
		leave := func() {
			t.Helper()
			if err := look.run(client); err != nil {
				t.Fatalf("%s: %v", look.name, err)
			}
		}
		if err := os.RemoveAll(filepath.Join(device.root, "work")); err != nil {
			t.Fatal(err)
		}
		if leave(); held() < 2 {
			t.Fatalf("%s: the store went while a worktree stands", look.name)
		}
		gitStock(t, filepath.Join(device.root, "beside"), "fsck", "--strict")
		if err := os.RemoveAll(filepath.Join(device.root, "beside")); err != nil {
			t.Fatal(err)
		}
		command, err := openGitStore(store, device.settings)
		if err != nil {
			t.Fatal(err)
		}
		if err := command.lock(ctx, false); err != nil {
			t.Fatal(err)
		}
		if leave(); held() < 2 {
			t.Errorf("%s: the store went under a command", look.name)
		}
		if err := command.Close(); err != nil {
			t.Fatal(err)
		}
		if leave(); held() != 0 {
			t.Errorf("%s: %d files stayed", look.name, held())
		}
		if refs := gitStock(t, store, "for-each-ref"); refs != "" {
			t.Errorf("%s: %q", look.name, refs)
		}
		again, _, err := device.clone("again", "")
		if err != nil {
			t.Fatal(err)
		}
		again.Close()
		if device.read("again", "README.md") != "one\n" {
			t.Errorf("%s: another checkout", look.name)
		}
	}
}

// iOS may give an app's files another place with an update. A session's worktree that moved with everything around it
// keeps its store, though nothing stands where it was registered: the next command there registers it anew, and the
// store then goes with it as any other. A worktree that is gone from a directory that still stands keeps nothing.
func TestGitHostStoreStaysWithAMovedWorktree(t *testing.T) {
	ctx := context.Background()
	device := newTestGitHostDevice(t, false)
	device.source.write("README.md", "one\n")
	device.source.commit("First")
	device.publish("main:main")
	const workspace = "Caches/ur-harness-0123456789abcdef"
	repository, _, err := device.clone("before/"+workspace+"/app", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.Close(); err != nil {
		t.Fatal(err)
	}
	device.release()
	stores := filepath.Join(device.root, "stores")
	store := filepath.Join(stores, gitHostStoreName("code.example/acme/app")+".git")
	client := &EvsClient{args: &EvsClientArgs{GitDirectory: stores, Git: device.settings}, settings: &EvsSettings{}}
	registered := func() (int, []string) {
		t.Helper()
		opened, err := openGitStore(store, device.settings)
		if err != nil {
			t.Fatal(err)
		}
		defer opened.Close()
		worktrees, err := opened.worktrees()
		if err != nil {
			t.Fatal(err)
		}
		directories := []string{}
		for _, worktree := range worktrees {
			directories = append(directories, worktree.Directory)
		}
		return len(strings.Fields(gitStock(t, store, "rev-list", "--all", "--objects"))), directories
	}
	if err := os.Rename(filepath.Join(device.root, "before"), filepath.Join(device.root, "after")); err != nil {
		t.Fatal(err)
	}
	client.sweepGitStores(ctx)
	if err := client.UpkeepGitStores(ctx); err != nil {
		t.Fatal(err)
	}
	if count, _ := registered(); count == 0 {
		t.Fatal("the store of a session whose files moved was emptied")
	}

	device.source.write("README.md", "two\n")
	device.source.commit("Second")
	device.publish("main:main")
	moved := device.open("after/" + workspace + "/app")
	if _, err := moved.Fetch(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if shown := gitStock(t, filepath.Join(device.root, "after", workspace, "app"), "show", "origin/main:README.md"); shown != "two\n" && shown != "two" {
		t.Errorf("the moved worktree fetched %q", shown)
	}
	if err := moved.Close(); err != nil {
		t.Fatal(err)
	}
	device.release()
	if _, directories := registered(); len(directories) != 1 || directories[0] != filepath.Join(device.root, "after", workspace, "app") {
		t.Errorf("registered at %q", directories)
	}

	if err := os.RemoveAll(filepath.Join(device.root, "after", workspace)); err != nil {
		t.Fatal(err)
	}
	client.sweepGitStores(ctx)
	if count, directories := registered(); count != 0 || len(directories) != 0 {
		t.Errorf("%d objects and %q stayed after the last worktree", count, directories)
	}
}
