//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// A search of a sparse worktree against the same search of the whole checkout (rg_sparse.go; DESIGN-COMPUTE §32.4's
// Worktrees), over a repository made here and a network that serves its blobs from memory.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The files of the tests' repository, whose checkout holds docs/ alone.
func testRgSparseFiles() map[string]string {
	return map[string]string{
		".gitignore":           "*.log\n",
		"README.md":            "a needle here\n",
		"build.log":            "needle in a log\n",
		"docs/guide.md":        "one\nneedle two\nthree\n",
		"docs/plain.md":        "nothing\n",
		"src/a.go":             "package a // needle\n",
		"src/b.go":             "package b\n",
		"src/deep/.ignore":     "skip.go\n",
		"src/deep/keep.go":     "// needle, needle\n",
		"src/deep/skip.go":     "// needle\n",
		"src/deep/z/last.go":   "// no match\n// needle\n",
		"vendor/lib/readme.md": "vendored\n",
	}
}

// A sparse worktree's network: its blobs, and what was asked of it.
type testRgSparseHost struct {
	*rgSparseTerminalHost
	// Each blob the store can bring.
	blobs map[EvsGitOid][]byte
	// The paths the index rules out, and what each question asked.
	ruledOut []string
	asked    [][]string
	// What each question for sizes asked.
	sized [][]string
	// The paths each fetch asked for, and what refuses one.
	fetched [][]string
	refuse  func(paths []string) error
}

// The paths the test rules out, the ask noted.
func (self *testRgSparseHost) ruleOut(ctx context.Context, worktree *rgSparseWorktree, query *SearchQuery, paths []string) ([]string, error) {
	self.asked = append(self.asked, slices.Clone(paths))
	out := []string{}
	for _, name := range paths {
		if slices.Contains(self.ruledOut, name) {
			out = append(out, name)
		}
	}
	return out, nil
}

// The sizes of paths' blobs, the ask noted.
func (self *testRgSparseHost) sizes(ctx context.Context, worktree *rgSparseWorktree, paths []string) (map[string]uint64, error) {
	self.sized = append(self.sized, slices.Clone(paths))
	oids, err := worktree.repository.unfetchedOids(paths)
	if err != nil {
		return nil, err
	}
	sizes := map[string]uint64{}
	for _, name := range paths {
		sizes[name] = uint64(len(self.blobs[oids[name]]))
	}
	return sizes, nil
}

// Fetches the blobs of paths, or refuses, the ask noted.
func (self *testRgSparseHost) fetch(ctx context.Context, worktree *rgSparseWorktree, paths []string) error {
	self.fetched = append(self.fetched, slices.Clone(paths))
	if self.refuse != nil {
		if err := self.refuse(paths); err != nil {
			return err
		}
	}
	oids, err := worktree.repository.unfetchedOids(paths)
	if err != nil {
		return err
	}
	for _, name := range paths {
		if _, err := worktree.repository.objects.WriteGitObject(evsGitBlobKind, self.blobs[oids[name]]); err != nil {
			return err
		}
	}
	return nil
}

// Every path fetched, sorted.
func (self *testRgSparseHost) brought() []string {
	return slices.Sorted(slices.Values(slices.Concat(self.fetched...)))
}

// A worktree of files at dir whose checkout holds the paths under docs/ alone.
func newTestRgSparseWorktree(t *testing.T, dir string, files map[string]string) *testRgSparseHost {
	t.Helper()
	host := &testRgSparseHost{rgSparseTerminalHost: &rgSparseTerminalHost{dir: dir}, blobs: map[EvsGitOid][]byte{}}
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	repository, err := InitGitRepository(t.Context(), &GitInitArgs{FileSystem: fileSystem, Remote: "ur://test/id:" + NewId().String(), Sparse: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	index := &GitIndex{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		content := []byte(files[name])
		oid := gitBlobOid(content)
		entry := &GitIndexEntry{Path: name, Mode: EvsGitModeFile, Oid: oid, Unwritten: !strings.HasPrefix(name, "docs/")}
		if entry.Unwritten {
			host.blobs[oid] = content
			err = repository.promises.record(&EvsGitBlobLocator{Oid: oid, Size: uint64(len(content)), RefId: NewId(), Version: 1})
		} else {
			_, err = repository.objects.WriteGitObject(evsGitBlobKind, content)
			writeTestRgSparseFile(t, dir, name, files[name])
		}
		if err != nil {
			t.Fatal(err)
		}
		index.Entries = append(index.Entries, entry)
	}
	// as a fetch keeps what it promised (git_promised.go)
	if err := errors.Join(repository.promises.finish(repository.objects.here), repository.Close()); err != nil {
		t.Fatal(err)
	}
	lock, err := repository.worktree.LockIndex()
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.Commit(index); err != nil {
		t.Fatal(err)
	}
	return host
}

// Writes one file under dir.
func writeTestRgSparseFile(t *testing.T, dir string, name string, content string) {
	t.Helper()
	held := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(held), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(held, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A search of dir as a terminal makes it, through host.
func testRgSparseSearch(t *testing.T, dir string, host rgSparseHost, args ...string) *RgResult {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	settings := DefaultHarnessSettings()
	tool := &harnessRgTool{
		local: &harnessWorkspace{root: root, capByteCount: settings.WorkspaceDesktopByteCount}, host: host,
		settings: settings, search: defaultHarnessRgSettings(),
	}
	result, err := tool.searchArgs(t.Context(), &RgArgs{Args: args})
	if err != nil {
		t.Fatalf("rg %q: %v", args, err)
	}
	return result
}

// A sparse worktree answers each search as the whole checkout does, in the same order and with the same status.
func TestRgSparseSearchesAsAWholeCheckout(t *testing.T) {
	whole := t.TempDir()
	if err := os.Mkdir(filepath.Join(whole, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range testRgSparseFiles() {
		writeTestRgSparseFile(t, whole, name, content)
	}
	for _, args := range [][]string{
		{"needle"},
		{"-n", "needle", "."},
		{"-l", "needle"},
		{"-c", "needle"},
		{"-c", "--include-zero", "needle"},
		{"--files-without-match", "needle"},
		{"--files"},
		{"--files", "--hidden", "src"},
		{"--no-ignore", "-l", "needle"},
		{"-v", "needle", "docs", "src"},
		{"needle", "src/deep", "src/a.go", "README.md"},
		{"needle", "src/deep/skip.go"},
		{"needle", "src/missing.go"},
		{"needle", "nowhere"},
		{"-g", "*.go", "-l", "needle"},
		{"-t", "md", "needle"},
		{"--max-depth", "2", "-l", "needle"},
		{"-C1", "needle", "src/deep/z"},
		{"-q", "vendored"},
		{"absent everywhere"},
		{"--json", "needle"},
		{"--json", "needle", "src", "vendor"},
		{"--stats", "needle"},
	} {
		want := testRgSparseSearch(t, whole, nil, args...)
		dir := t.TempDir()
		host := newTestRgSparseWorktree(t, dir, testRgSparseFiles())
		// what the index of this repository says of the word
		if slices.Contains(args, "needle") {
			host.ruledOut = []string{"src/b.go", "vendor/lib/readme.md"}
		}
		got := testRgSparseSearch(t, dir, host, args...)
		if testRgUntimed(got.Text) != testRgUntimed(want.Text) || got.ExitCode != want.ExitCode {
			t.Errorf("rg %q over the sparse worktree:\n%s(exit %d), want\n%s(exit %d)", args, got.Text, got.ExitCode, want.Text, want.ExitCode)
		}
		if 0 < len(host.ruledOut) && slices.Contains(host.brought(), "src/b.go") && !slices.Contains(args, "-v") {
			t.Errorf("rg %q fetched a file the index rules out: %q", args, host.fetched)
		}
	}
}

// Of the unfetched files only those a search has to read are fetched: not one the index rules out, none a glob, an
// ignore file or an operand leaves out, and none twice.
func TestRgSparseFetchesCandidatesAlone(t *testing.T) {
	dir := t.TempDir()
	host := newTestRgSparseWorktree(t, dir, testRgSparseFiles())
	host.ruledOut = []string{"src/b.go", "vendor/lib/readme.md"}
	if result := testRgSparseSearch(t, dir, host, "-l", "needle", "src"); result.Text != "src/a.go\nsrc/deep/keep.go\nsrc/deep/z/last.go\n" {
		t.Fatalf("the search: %q", result.Text)
	}
	if want := []string{".gitignore", "src/a.go", "src/deep/.ignore", "src/deep/keep.go", "src/deep/z/last.go"}; !slices.Equal(host.brought(), want) {
		t.Fatalf("fetched %q, want %q", host.brought(), want)
	}
	// the ignore files came together, and the candidates in the one round after them
	if len(host.fetched) != 2 {
		t.Fatalf("%d fetches: %q", len(host.fetched), host.fetched)
	}
	if len(host.asked) != 1 || !slices.Equal(host.asked[0], []string{"src/a.go", "src/b.go", "src/deep/keep.go", "src/deep/z/last.go"}) {
		t.Fatalf("the index was asked %q", host.asked)
	}
	// what the store holds by now is read from it
	host.fetched, host.asked = nil, nil
	if result := testRgSparseSearch(t, dir, host, "-l", "needle", "src"); result.ExitCode != 0 || len(host.fetched) != 0 {
		t.Fatalf("the second search fetched %q: %q", host.fetched, result.Text)
	}
	if len(host.asked) != 1 || !slices.Equal(host.asked[0], []string{"src/b.go"}) {
		t.Fatalf("the second search asked %q", host.asked)
	}
	// a search every file can match asks the index nothing
	host.fetched, host.asked = nil, nil
	testRgSparseSearch(t, dir, host, "-c", "-v", "needle", "src/b.go")
	if len(host.asked) != 0 || !slices.Equal(host.brought(), []string{"src/b.go"}) {
		t.Fatalf("an inverted search asked %q and fetched %q", host.asked, host.fetched)
	}
	// nothing was checked out
	if _, err := os.Lstat(filepath.Join(dir, "src")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the search wrote the checkout: %v", err)
	}
}

// A file that cannot be fetched is never passed over in silence: the files on disk are searched, the count and the
// reason are said, the status is 2, and a store that answers nothing is asked a few times, not once a file.
func TestRgSparseSaysWhatItCouldNotRead(t *testing.T) {
	files := map[string]string{"docs/guide.md": "needle\n"}
	for _, name := range strings.Fields("a b c d e f g h i j k l") {
		files["src/"+name+".go"] = "needle " + name + "\n"
	}
	dir := t.TempDir()
	host := newTestRgSparseWorktree(t, dir, files)
	host.refuse = func(paths []string) error { return errors.New("the store cannot be reached") }
	result := testRgSparseSearch(t, dir, host, "needle")
	want := "docs/guide.md:needle\n[sidecar] 12 files of a sparse clone are not fetched and were not read: the store cannot be reached\n"
	if result.ExitCode != 2 || !strings.HasPrefix(result.Text, want) {
		t.Fatalf("offline: %q (exit %d)", result.Text, result.ExitCode)
	}
	// each failure asks for its round and then for its own file
	if limit := 2 * defaultRgSparseSettings().FetchFailureCount; limit < len(host.fetched) {
		t.Fatalf("%d fetches asked of a store that answers none", len(host.fetched))
	}
	// one file's own failure costs that file alone
	dir = t.TempDir()
	host = newTestRgSparseWorktree(t, dir, files)
	host.refuse = func(paths []string) error {
		if slices.Contains(paths, "src/c.go") {
			return errors.New("erased")
		}
		return nil
	}
	result = testRgSparseSearch(t, dir, host, "-l", "needle")
	if result.ExitCode != 2 || strings.Contains(result.Text, "src/c.go") || !strings.Contains(result.Text, "src/d.go\n") || !strings.Contains(result.Text, "src/l.go\n") ||
		!strings.Contains(result.Text, "[sidecar] 1 file of a sparse clone is not fetched and was not read: erased\n") {
		t.Fatalf("one erased file: %q (exit %d)", result.Text, result.ExitCode)
	}
	// a listing needs no body
	host.fetched = nil
	if result := testRgSparseSearch(t, dir, host, "--files", "src"); result.ExitCode != 0 || strings.Count(result.Text, "\n") != 12 || len(host.fetched) != 0 {
		t.Fatalf("--files: %q (exit %d), fetched %q", result.Text, result.ExitCode, host.fetched)
	}
}

// A file past the read's limit by the size its promise states is refused before a byte of it is fetched: a promise the
// worktree keeps itself, and one in the device's store, whose size the host is asked for with those of the files after it.
func TestRgSparseRefusesALargeFileUnfetched(t *testing.T) {
	for name, want := range map[string][][]string{"its own promises": nil, "the store's promises": {{"src/big.txt", "src/small.txt"}}} {
		dir := t.TempDir()
		host := newTestRgSparseWorktree(t, dir, map[string]string{"docs/a.md": "x\n", "src/big.txt": strings.Repeat("needle\n", 1000), "src/small.txt": "needle\n"})
		if want != nil {
			// what a worktree that borrows its store lacks
			if err := os.RemoveAll(filepath.Join(dir, filepath.FromSlash(gitPromisedDirectory))); err != nil {
				t.Fatal(err)
			}
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		settings := DefaultHarnessSettings()
		settings.GrepFileByteCount = 1000
		tool := &harnessRgTool{
			local: &harnessWorkspace{root: root, capByteCount: settings.WorkspaceDesktopByteCount}, host: host,
			settings: settings, search: defaultHarnessRgSettings(),
		}
		result, err := tool.searchArgs(t.Context(), &RgArgs{Args: []string{"needle"}})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(result.Text, "src/small.txt:needle\n") || !strings.Contains(result.Text, "src/big.txt: ") || result.ExitCode != 2 {
			t.Fatalf("%s: the search: %q (exit %d)", name, result.Text, result.ExitCode)
		}
		if !slices.Equal(host.brought(), []string{"src/small.txt"}) {
			t.Fatalf("%s: fetched %q", name, host.fetched)
		}
		if !slices.EqualFunc(host.sized, want, slices.Equal) {
			t.Fatalf("%s: the sizes asked for: %q, want %q", name, host.sized, want)
		}
	}
}

// The searched directory may lie below the worktree's top, and a file on disk stands for the unfetched one of its name.
func TestRgSparseSearchesFromBelowTheTop(t *testing.T) {
	dir := t.TempDir()
	host := newTestRgSparseWorktree(t, dir, testRgSparseFiles())
	writeTestRgSparseFile(t, dir, "src/a.go", "changed here\n")
	below := filepath.Join(dir, "src")
	host.rgSparseTerminalHost.dir = below
	if result := testRgSparseSearch(t, below, host, "-l", "needle"); result.Text != "deep/keep.go\ndeep/z/last.go\n" {
		t.Fatalf("from src: %q", result.Text)
	}
	if slices.Contains(host.brought(), "src/a.go") || slices.Contains(host.brought(), "README.md") {
		t.Fatalf("fetched %q", host.fetched)
	}
	if result := testRgSparseSearch(t, below, host, "changed", "a.go"); result.Text != "changed here\n" {
		t.Fatalf("the file on disk: %q", result.Text)
	}
}

// A repository that is no sparse clone of this git's is searched as it stands on disk, and neither it nor a sparse
// one's own files are written by a search: a config stock git reads stays byte for byte.
func TestRgSparseLeavesAWorktreeAsItIs(t *testing.T) {
	outer := t.TempDir()
	config := []byte("[core]\n\tfsmonitor = kept\n")
	writeTestRgSparseFile(t, outer, "stock/.git/config", string(config))
	writeTestRgSparseFile(t, outer, "stock/a.txt", "needle\n")
	if err := os.MkdirAll(filepath.Join(outer, "clone"), 0o755); err != nil {
		t.Fatal(err)
	}
	host := newTestRgSparseWorktree(t, filepath.Join(outer, "clone"), testRgSparseFiles())
	writeTestRgSparseFile(t, outer, "clone/.git/config", string(config))
	index, err := os.ReadFile(filepath.Join(outer, "clone", ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	host.rgSparseTerminalHost.dir = outer
	result := testRgSparseSearch(t, outer, host, "-l", "needle")
	want := "clone/README.md\nclone/docs/guide.md\nclone/src/a.go\nclone/src/deep/keep.go\nclone/src/deep/z/last.go\nstock/a.txt\n"
	if result.Text != want || result.ExitCode != 0 {
		t.Fatalf("two worktrees: %q (exit %d)", result.Text, result.ExitCode)
	}
	for _, name := range []string{"stock/.git/config", "clone/.git/config"} {
		if held, err := os.ReadFile(filepath.Join(outer, name)); err != nil || !bytes.Equal(held, config) {
			t.Fatalf("%s: %q, %v", name, held, err)
		}
	}
	if held, err := os.ReadFile(filepath.Join(outer, "clone", ".git", "index")); err != nil || !bytes.Equal(held, index) {
		t.Fatalf("the search changed the index: %v", err)
	}
	// one that does not read is said, never searched as if it held every file
	writeTestRgSparseFile(t, outer, "clone/.git/ur/state", "not json")
	result = testRgSparseSearch(t, outer, host, "-l", "needle")
	if result.ExitCode != 2 || !strings.HasPrefix(result.Text, "clone/docs/guide.md\nstock/a.txt\n[sidecar] a sparse clone here does not read") {
		t.Fatalf("a broken state: %q (exit %d)", result.Text, result.ExitCode)
	}
}

// An agent's grep of workspace through host: its text and exit status.
func testRgSparseGrep(t *testing.T, workspace *harnessWorkspace, host rgSparseHost, args ...string) (string, int) {
	t.Helper()
	input, err := json.Marshal(&RgArgs{Args: args})
	if err != nil {
		t.Fatal(err)
	}
	tool := &harnessRgTool{host: host, settings: DefaultHarnessSettings(), search: defaultHarnessRgSettings()}
	result, err := tool.grep(harnessGrepTestContext(t, workspace), input, defaultRgGnuSettings())
	if err != nil {
		t.Fatalf("grep %q: %v", args, err)
	}
	details := harnessGnuGrepTestDetails{}
	if err := json.Unmarshal(result.Details, &details); err != nil {
		t.Fatal(err)
	}
	return result.Text, details.ExitCode
}

// grep, the same tool under its other name, reaches the unfetched files through the same candidates, under the ignore
// files it keeps to in a whole checkout.
func TestRgSparseGrep(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 64*1024*1024)
	host := newTestRgSparseWorktree(t, workspace.HostPath(), testRgSparseFiles())
	host.ruledOut = []string{"src/b.go", "vendor/lib/readme.md"}
	grep := func(args ...string) (string, int) { return testRgSparseGrep(t, workspace, host, args...) }
	if text, code := grep("-rl", "needle", "src"); code != 0 || text != "src/a.go\nsrc/deep/keep.go\nsrc/deep/z/last.go\n" {
		t.Fatalf("grep -rl: %q (exit %d)", text, code)
	}
	if slices.Contains(host.brought(), "src/b.go") {
		t.Fatalf("grep fetched a file the index rules out: %q", host.fetched)
	}
	if text, code := grep("-c", "needle", "src/a.go", "src/b.go"); code != 0 || text != "src/a.go:1\nsrc/b.go:0\n" {
		t.Fatalf("grep -c: %q (exit %d)", text, code)
	}
	if text, code := grep("-L", "needle", "src/a.go", "src/b.go"); !strings.HasPrefix(text, "src/b.go\n") || strings.Contains(text, "src/a.go") {
		t.Fatalf("grep -L: %q (exit %d)", text, code)
	}
}

// A link on disk is followed over the files on disk, beside the unfetched files of the same search.
func TestRgSparseFollowsLinksOnDisk(t *testing.T) {
	if !rgWalkWorkspaceLinksSupported {
		t.Skip("this system's workspace resolves no links")
	}
	workspace := newHarnessTestWorkspace(t, 64*1024*1024)
	host := newTestRgSparseWorktree(t, workspace.HostPath(), testRgSparseFiles())
	if err := os.Symlink("guide.md", filepath.Join(workspace.HostPath(), "docs", "alias.md")); err != nil {
		t.Fatal(err)
	}
	if text, code := testRgSparseGrep(t, workspace, host, "-Rl", "needle", "docs", "src"); code != 0 || text != "docs/alias.md\ndocs/guide.md\nsrc/a.go\nsrc/deep/keep.go\nsrc/deep/z/last.go\n" {
		t.Fatalf("grep -Rl: %q (exit %d)", text, code)
	}
}

// A row of the index speaks for an unfetched file only where the path's current version is the very blob the worktree's
// commit names: a file changed since is read.
func TestRgSparseIndexSpeaksForItsOwnBlob(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "kept.txt", "omega\n", false)
	world.write(t, "moved.txt", "omega\n", false)
	listing, err := world.repo.List(t.Context(), &EvsReadArgs{})
	if err != nil {
		t.Fatal(err)
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	query, err := searchRequestQuery(t.Context(), &SearchRequest{Regex: true, Text: "alpha"}, normalizer)
	if err != nil {
		t.Fatal(err)
	}
	content := newIndexEvsStore(world.repo, nil, false)
	content.searchMetadata = true
	candidates := &rgIndexCandidates{
		content: content, refKey: make([]byte, 32), refId: listing.RefId, version: listing.HeadVersion, query: query, chunkBytes: 65536,
		winners: indexNewMergeWinners(), verdicts: map[string]rgIndexVerdict{},
	}
	for _, name := range []string{"kept.txt", "moved.txt"} {
		written, err := world.repo.ReadHead(t.Context(), &EvsReadArgs{Path: name}, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		key, err := indexDocKey(candidates.refKey, candidates.refId, []byte(name), 0)
		if err != nil {
			t.Fatal(err)
		}
		keys := indexTrigrams([]byte("omega"))
		candidates.winners.consider(&indexMergeCandidate{kind: indexEntryFull, key: key, version: written.Version, keys: keys, row: &indexRow{
			docKind: indexDocFile, locator: name, byteCount: uint64(len("omega\n")), trigramCount: uint64(len(keys)),
		}})
	}
	// the worktree's commit holds kept.txt as the ref does now, and moved.txt as it was before
	candidates.oids = map[string]EvsGitOid{"kept.txt": gitBlobOid([]byte("omega\n")), "moved.txt": gitBlobOid([]byte("alpha\n"))}
	if !candidates.judge(t.Context(), []string{"kept.txt", "moved.txt"}, false) {
		t.Fatal("the versions did not read")
	}
	if !candidates.verdicts["kept.txt"].excluded || candidates.verdicts["moved.txt"].excluded {
		t.Fatalf("the verdicts: %+v", candidates.verdicts)
	}
}
