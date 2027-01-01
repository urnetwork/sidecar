//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// The test store signs and seals its own pushes. A separate reader
// verifies the records with its own pins, just like a second device.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The content writer and search reader deliberately share no read cache.
type rgEvsFixture struct {
	writer *evsTestWriter
	reader *evsTestClient
	repo   *EvsRepo
}

// Use the EVS format 2 test holder and normal receipt implementation.
func newRgEvsFixture(t *testing.T, kind protocol.RepoKind) *rgEvsFixture {
	t.Helper()
	writer, _, _ := newEvsTestDropPusher(t)
	writer.world.config.repo.Kind = kind
	reader := writer.world.reader(t, writer.world.signer.sidecarId)
	reader.client.args.Gkm = writer.gkm
	reader.client.args.Transport = &evsTestTransport{handler: writer.server}
	reader.client.http.transport = wrapSidecarApiTransport(reader.client.args.Transport)
	return &rgEvsFixture{writer: writer, reader: reader, repo: reader.client.Repo(writer.world.repoId)}
}

// One real push per version, including the provenance record.
func (self *rgEvsFixture) write(t *testing.T, name, text string, untrusted bool) {
	t.Helper()
	self.writer.server.know(name)
	if _, err := self.writer.repo.Write(t.Context(), &EvsWriteArgs{Path: name, Content: strings.NewReader(text), Size: int64(len(text)), Versioning: "off", Tainted: untrusted, LimitedUse: untrusted}); err != nil {
		t.Fatal(err)
	}
}

// An admitted scope exposes this one test source. No operating system
// lookup can turn a test name into another source.
func (self *rgEvsFixture) access(private bool) *RgAccess {
	return &RgAccess{Repos: []*RgRepo{{Remote: EvsRepoRemote{Url: "ur://fixture/repo"}, Private: private, Reader: self.repo, Allow: func(ref, name string) bool { return ref == "" }}}}
}

// Sorted output and the line, byte and column values match the 15.2.0
// pipe format. The server never returns matching plaintext to the reader.
func TestRgEvsVerifiedPipe(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "z.txt", "one\nneedle\n", false)
	world.write(t, "a.txt", "abc needle\n", false)
	access := world.access(false)
	out, err := access.Search(t.Context(), &RgArgs{Args: []string{"-n", "--column", "-b", "needle", "ur://fixture/repo"}})
	if err != nil {
		t.Fatal(err)
	}
	want := "ur://fixture/repo/a.txt:1:5:0:abc needle\nur://fixture/repo/z.txt:2:1:4:needle\n"
	if out.Text != want || out.ExitCode != 0 {
		t.Fatalf("metadata pipe %q, exit %d", out.Text, out.ExitCode)
	}
}

// A search over refs takes the flags that ask for what its output already is, and ripgrep's own that change none, with
// their values attached, apart or in a cluster. A value it has no form of is refused by name, and a later -N holds
// against --column.
func TestRgEvsTakesFlagsThatChangeNothing(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "a.txt", "abc needle\nNEEDLE\n", false)
	const numbered, plain = "ur://fixture/repo/a.txt:1:abc needle\n", "ur://fixture/repo/a.txt:abc needle\n"
	for _, cell := range []struct {
		argv []string
		want string
	}{
		{argv: []string{"-n", "--no-heading", "--color=never", "--sort", "path", "--engine=default"}, want: numbered},
		{argv: []string{"-n", "-j4", "--threads", "2", "--mmap", "--no-mmap", "--line-buffered", "--block-buffered"}, want: numbered},
		{argv: []string{"-nj", "4", "--no-config", "--no-messages", "--no-ignore-messages", "--one-file-system"}, want: numbered},
		{argv: []string{"-n", "--dfa-size-limit=1G", "--regex-size-limit", "0", "--sort=none"}, want: numbered},
		{argv: []string{"-n", "-i", "-s"}, want: numbered},
		{argv: []string{"-n", "-N"}, want: plain},
		{argv: []string{"--no-line-number", "--column"}, want: "ur://fixture/repo/a.txt:5:abc needle\n"},
		{argv: []string{"-N", "-n", "--column"}, want: "ur://fixture/repo/a.txt:1:5:abc needle\n"},
	} {
		out, err := world.access(false).Search(t.Context(), &RgArgs{Args: append(slices.Clone(cell.argv), "needle", "ur://fixture/repo")})
		if err != nil || out.ExitCode != 0 || out.Text != cell.want {
			t.Errorf("rg %q printed %+v, %v, wanted %q", cell.argv, out, err, cell.want)
		}
	}
	for flag, argv := range map[string][]string{
		"--color": {"--color=always"}, "--sort": {"--sort=accessed"}, "--engine": {"--engine", "pcre2"},
	} {
		out, err := world.access(false).Search(t.Context(), &RgArgs{Args: append(slices.Clone(argv), "needle", "ur://fixture/repo")})
		if err != nil || out.ExitCode != 2 || !strings.HasPrefix(out.Text, "not supported by ur rg: "+flag+"; supported: ") {
			t.Errorf("rg %q was answered %+v, %v", argv, out, err)
		}
	}
	for _, argv := range [][]string{{"-j", "many"}, {"--dfa-size-limit=large"}} {
		out, err := world.access(false).Search(t.Context(), &RgArgs{Args: append(slices.Clone(argv), "needle", "ur://fixture/repo")})
		if err != nil || out.ExitCode != 2 || !strings.HasPrefix(out.Text, "rg: error parsing flag "+argv[0][:2]) {
			t.Errorf("rg %q was answered %+v, %v", argv, out, err)
		}
	}
}

// Do not open a body before its mandatory mark and the explicit taint.
func TestRgEvsVerifiedMarksPrecedeBody(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "foreign.txt", strings.Repeat("ordinary line\n", 8192)+"needle\n", true)
	access := world.access(false)
	marked, tainted := false, false
	access.Taint = func(context.Context) error { tainted = true; return nil }
	access.Mark = func(_ context.Context, m HarnessMark) error {
		if m == HarnessMarkLimitedUse {
			marked = true
		}
		return nil
	}
	receipts := NewEvsReceiptGate(world.reader.client, nil)
	count := 0
	world.reader.client.SetPreDecrypt(func(ctx context.Context, repoId, refId Id, objects [][]byte) error {
		read := evsReadContextOf(ctx)
		if read.Purpose != RecordReadPurposeSearch || !read.NoSession {
			return errors.New("missing search receipt attribution")
		}
		if len(objects) != 0 {
			count++
			if !tainted || !marked {
				return errors.New("body reached before durable marks")
			}
		}
		return receipts(ctx, repoId, refId, objects)
	})
	out, err := access.Search(t.Context(), &RgArgs{Args: []string{"--ur-untrusted=include", "needle", "ur://fixture/repo"}})
	if err != nil || !out.Untrusted || !strings.Contains(out.Text, "foreign.txt") || count == 0 {
		t.Fatalf("guarded search %+v, %d body receipts, %v", out, count, err)
	}
}

// Abort the complete result if a later read advances the verified pin.
func TestRgEvsVerifiedReaderMoves(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "first.txt", "one\n", false)
	access := world.access(false)
	ref, _, err := access.operand("ur://fixture/repo")
	if err != nil {
		t.Fatal(err)
	}
	root := &rgEvsDirectory{ref: ref, dir: "."}
	defer root.close()
	if err := ref.open(t.Context(), &rgArgs{}, &SearchQuery{}); err != nil {
		t.Fatal(err)
	}
	world.write(t, "second.txt", "two\n", false)
	head, err := world.repo.readHeadAlone(t.Context(), ref.refId, true)
	if err != nil || head.Version <= ref.head {
		t.Fatal("fresh read failed", err)
	}
	if err := root.usable(t.Context()); err == nil {
		t.Fatal("old pin remained usable")
	}
}

// What lands while a search runs starts it over, so the agent gets one state whole and no error: the new head's lines
// after a push, the same lines after a change of the network's configuration. One that never holds still ends in the
// error that says to search again.
func TestRgEvsStartsOverWhereTheStateMoves(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "first.txt", "one\n", false)
	listing, err := world.repo.List(t.Context(), &EvsReadArgs{})
	if err != nil {
		t.Fatal(err)
	}
	access := world.access(false)
	// what lands as the search comes to the first file, and whether it lands again each time
	var move func()
	again := false
	access.Repos[0].Allow = func(_ string, name string) bool {
		if name == "first.txt" && move != nil {
			landing := move
			if !again {
				move = nil
			}
			landing()
		}
		return true
	}
	names := []string{"first.txt"}
	push := func() {
		names = append(names, fmt.Sprintf("later-%02d.txt", len(names)))
		world.write(t, names[len(names)-1], "one\n", false)
		if _, err := world.repo.readHeadAlone(t.Context(), listing.RefId, true); err != nil {
			t.Fatal(err)
		}
	}
	search := func() (*RgResult, error) {
		return access.Search(t.Context(), &RgArgs{Args: []string{"-n", "one", "ur://fixture/repo"}})
	}
	check := func(what string) {
		t.Helper()
		result, err := search()
		want := ""
		for _, name := range names {
			want += "ur://fixture/repo/" + name + ":1:one\n"
		}
		if err != nil || result.Text != want || result.ExitCode != 0 || move != nil {
			t.Fatalf("a search that %s crossed printed %+v, wanted %q: %v", what, result, want, err)
		}
	}
	move = push
	check("a push")
	again, move = true, push
	if result, err := search(); !errors.Is(err, ErrSearchCursorExpired) || len(names) < 2+defaultHarnessRgSettings().attemptCount {
		t.Fatalf("a search whose repo never held still through %d pushes printed %+v: %v", len(names), result, err)
	}
	again, move = false, func() { world.writer.world.config.setPin(2) }
	check("a change of the configuration")
}

// Once the old name is removed, the next invocation must see exactly
// the replacement's content, even with the prior reader and cache.
func TestRgEvsVerifiedRename(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "docs/old.txt", "one\n", false)
	access := world.access(false)
	query := &RgArgs{Args: []string{"-H", "one|two", "ur://fixture/repo/docs"}}
	first, err := access.Search(t.Context(), query)
	if err != nil || first.Text != "ur://fixture/repo/docs/old.txt:one\n" {
		t.Fatalf("before %+v %v", first, err)
	}
	world.writer.server.know("docs/new.txt")
	if _, err := world.writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{
		{Path: "docs/old.txt", Remove: true},
		{Path: "docs/new.txt", Content: strings.NewReader("two\n")},
	}}); err != nil {
		t.Fatal(err)
	}
	second, err := access.Search(t.Context(), query)
	if err != nil || second.Text != "ur://fixture/repo/docs/new.txt:two\n" {
		t.Fatalf("after %+v %v", second, err)
	}
}

// A vault's shared files require a private mark before the first read.
// A policy change while a walk is live invalidates the complete result.
func TestRgEvsVerifiedVaultGrant(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_VAULT)
	world.write(t, "docs/private.txt", "one\n", false)
	access := world.access(true)
	private := false
	access.Mark = func(_ context.Context, mark HarnessMark) error {
		private = private || mark == HarnessMarkPrivate
		return nil
	}
	fresh := 0
	world.writer.world.beforeRead = func(read *protocol.EvsReadRequest) {
		if read.GetFresh() {
			fresh++
		}
		if !private {
			t.Fatal("unmarked vault read")
		}
	}
	ref, _, err := access.operand("ur://fixture/repo/docs")
	if err != nil {
		t.Fatal(err)
	}
	root := &rgEvsDirectory{ref: ref, dir: "."}
	defer root.close()
	if err := ref.open(t.Context(), &rgArgs{}, &SearchQuery{}); err != nil {
		t.Fatal(err)
	}
	if !private || fresh == 0 {
		t.Fatal("missing private mark or fresh signed head")
	}
	world.writer.world.config.setPin(2)
	if err := root.usable(t.Context()); err == nil {
		t.Fatal("old authorization remained usable")
	}
}

// A bounded search can read the sealed size and refuse the file without
// fetching even the first data range. The model receives a trusted stop.
func TestRgEvsVerifiedSizeBeforeBody(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "above.txt", strings.Repeat("a full record\n", 8192), false)
	access := world.access(false)
	ranges := 0
	world.writer.world.beforeRead = func(read *protocol.EvsReadRequest) { ranges += len(read.GetRanges()) }
	result, err := access.Search(t.Context(), &RgArgs{Args: []string{"--ur-max-read=1", "record", "ur://fixture/repo"}})
	if err != nil || result.Stop != harnessRgReadLimit || ranges != 0 {
		t.Fatalf("limit %+v, ranges %d, %v", result, ranges, err)
	}
}

// The summary printer's ripgrep 15.2.0 reference forms must hold for a
// signed EVS walk too. Counts and file names require different decisions
// for a path that has no matching lines.
func TestRgEvsVerifiedSummaryForms(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "third.txt", "only hay\n", false)
	world.write(t, "second.txt", "needle\nneedle\n", false)
	world.write(t, "first.txt", "needle needle\n", false)
	access := world.access(false)
	root := "ur://fixture/repo"
	for _, entry := range []struct {
		option string
		want   string
	}{
		{option: "--count", want: root + "/first.txt:1\n" + root + "/second.txt:2\n"},
		{option: "--count-matches", want: root + "/first.txt:2\n" + root + "/second.txt:2\n"},
		{option: "--files-with-matches", want: root + "/first.txt\n" + root + "/second.txt\n"},
		{option: "--files-without-match", want: root + "/third.txt\n"},
	} {
		out, err := access.Search(t.Context(), &RgArgs{Args: []string{entry.option, "needle", root}})
		if err != nil || out == nil || out.ExitCode != 0 || out.Text != entry.want {
			t.Fatalf("%s summary %+v, %v, want %q", entry.option, out, err, entry.want)
		}
	}
}

// A clustered -o prints each occurrence at its own byte column and
// absolute byte offset. The final filename option wins on an EVS path.
func TestRgEvsVerifiedMatchLocations(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "note.txt", "é n n\n", false)
	access := world.access(false)
	out, err := access.Search(t.Context(), &RgArgs{Args: []string{"-HobI", "--column", "n", "ur://fixture/repo"}})
	if err != nil || out.ExitCode != 0 || out.Text != "1:4:3:n\n1:6:5:n\n" {
		t.Fatalf("byte positions %+v, %v", out, err)
	}
}

// A search asks for each directory once at a head: the next one there reads the root, to learn the head, and the one
// file it matches. A push is seen by the search after it, in a directory that was held.
func TestRgEvsAsksForADirectoryOnceAHead(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	want := "ur://fixture/repo/d00/file.txt:needle\n"
	world.write(t, "d00/file.txt", "needle\n", false)
	const directoryCount = 12
	for index := 1; index < directoryCount; index += 1 {
		world.write(t, fmt.Sprintf("d%02d/file.txt", index), "hay\n", false)
	}
	counted := &rgCountingHandler{handler: world.writer.server}
	world.reader.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: counted})
	access := world.access(false)
	search := func() int {
		t.Helper()
		before := counted.count
		// the glob keeps the search to one file, though ripgrep enters each directory whatever the glob
		result, err := access.Search(t.Context(), &RgArgs{Args: []string{"-H", "needle", "-g", "**/d00/*.txt", "ur://fixture/repo"}})
		if err != nil || result.Text != want {
			t.Fatalf("the search printed %+v, wanted %q: %v", result, want, err)
		}
		return counted.count - before
	}
	first, second := search(), search()
	// one request a directory would alone be more than the second search makes in all
	if first < directoryCount || directoryCount <= second {
		t.Errorf("the first search at a head made %d requests, the second %d", first, second)
	}
	world.write(t, "d00/more.txt", "needle\n", false)
	want += "ur://fixture/repo/d00/more.txt:needle\n"
	search()
}

// The searches of a run open the same files again and again: a text that one of them read, the next one at that head
// takes from the device's memory, and evs is asked for the head alone. A held text stands for its own version, keeps its
// writer's trust, goes with an erasure, and costs nothing of what a search may read.
func TestRgEvsReadsAFileOnceAHead(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	client := world.reader.client
	client.searchNames.Store(true)
	const fileCount = 12
	want := ""
	for index := range fileCount {
		name := fmt.Sprintf("f%02d.txt", index)
		world.write(t, name, "needle\n", false)
		want += "ur://fixture/repo/" + name + ":needle\n"
	}
	world.write(t, "foreign.txt", "needle\n", true)
	ranges := 0
	world.writer.world.beforeRead = func(read *protocol.EvsReadRequest) { ranges += len(read.GetRanges()) }
	counted := &rgCountingHandler{handler: world.writer.server}
	client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: counted})
	access := world.access(false)
	access.Taint = func(context.Context) error { return nil }
	marks := 0
	access.Mark = func(context.Context, HarnessMark) error { marks += 1; return nil }
	search := func(what string, args ...string) (*RgResult, int) {
		t.Helper()
		before := counted.count
		ranges, marks = 0, 0
		result, err := access.Search(t.Context(), &RgArgs{Args: append(args, "needle", "ur://fixture/repo")})
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return result, counted.count - before
	}
	check := func(what string, read bool) {
		t.Helper()
		result, count := search(what)
		// the foreign file matches too, and is withheld whether its text is held or not
		if !strings.HasPrefix(result.Text, want) || strings.Contains(result.Text, "foreign.txt") || !strings.Contains(result.Text, "1 file from an untrusted writer matched and is withheld") {
			t.Fatalf("%s printed %q, wanted %q and one file withheld", what, result.Text, want)
		}
		if marks != 1 {
			t.Errorf("%s marked its run %d times for the one file of limited use", what, marks)
		}
		if read != (fileCount <= count) || read != (0 < ranges) {
			t.Errorf("%s made %d requests and read %d ranges of content", what, count, ranges)
		}
	}
	check("the first search", true)
	check("the second search", false)
	// a search may read less than one file here, and what the device holds is none of it
	if result, _ := search("a search of held texts", "--ur-max-read=8"); result.Stop != "" || !strings.HasPrefix(result.Text, want) {
		t.Errorf("a search of held texts alone stopped with %q after %q", result.Stop, result.Text)
	}
	// where the run takes untrusted text in, the held one is still shown as untrusted
	if result, _ := search("a search that includes untrusted files", "--ur-untrusted=include"); !result.Untrusted || !strings.Contains(result.Text, "ur://fixture/repo/foreign.txt:needle\n") || ranges != 0 {
		t.Errorf("the held untrusted file came as %+v, after %d ranges of content", result, ranges)
	}
	// what a push changed is read anew
	world.write(t, "f00.txt", "needle again\n", false)
	want = strings.Replace(want, "f00.txt:needle\n", "f00.txt:needle again\n", 1)
	if _, err := world.repo.List(t.Context(), &EvsReadArgs{Fresh: true}); err != nil {
		t.Fatal(err)
	}
	if result, _ := search("the first search after a push"); !strings.HasPrefix(result.Text, want) || ranges == 0 {
		t.Errorf("after a push the search printed %q, wanted %q, with %d ranges of content", result.Text, want, ranges)
	}
	check("the second search after the push", false)
	// What takes content away takes both copies in memory: the texts searches keep, and the client's shared reads, which
	// keep a file's checked content for every caller (DESIGN-THIRD-PASS.md §53.4). A slot that an ERASE can destroy is
	// never in the shared ones (evs_read_join_erased_test.go), and an executed drop empties them (evs_drop_executed.go).
	client.searchTexts.forget(world.repo.repoId)
	// what this device's reads share goes with an erasure too, by its own rules (evs_read_shared.go)
	client.sharing.forget()
	check("the search after an erasure", true)
}

// Counts the requests a handler serves.
type rgCountingHandler struct {
	handler http.Handler
	count   int
}

// Counts the request, then serves it.
func (self *rgCountingHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	self.count += 1
	self.handler.ServeHTTP(writer, request)
}

// With its store out of reach a device rules files out by the index an earlier search of the same head left: those were
// never read, so it holds no copy of them to search instead. The index of a repo git pushes to is in a ref of its own,
// whose head nobody can ask for then. A statement of the network that landed after that search takes nothing from it, since
// nobody can read the index to judge it anew (FIND-4's search away); a search that reaches the store judges it anew.
func TestRgEvsRulesFilesOutByTheIndexHeldWhileItsStoreIsAway(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "first.txt", "omega\n", false)
	listing, err := world.repo.List(t.Context(), &EvsReadArgs{})
	if err != nil {
		t.Fatal(err)
	}
	client := world.reader.client
	pin, found, err := client.pins.Pin(world.repo.repoId, listing.RefId)
	if err != nil || !found || pin.Version != listing.HeadVersion {
		t.Fatalf("the pin is %+v, not version %d: %v", pin, listing.HeadVersion, err)
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	query, err := searchRequestQuery(t.Context(), &SearchRequest{Regex: true, Text: "alpha"}, normalizer)
	if err != nil {
		t.Fatal(err)
	}
	counted := &rgCountingHandler{handler: world.writer.server}
	client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: counted})
	content := evsFileVersionHead{repoId: world.repo.repoId, refId: listing.RefId, version: listing.HeadVersion, chain: pin.Chain}
	for _, c := range []struct {
		name   string
		git    bool
		index  evsFileVersionHead
		policy string
	}{
		{name: "an index in the ref itself", index: content, policy: world.repo.searchPolicy()},
		{name: "an index in a ref of its own", git: true, index: evsFileVersionHead{repoId: world.repo.repoId, refId: evsTestId("its index's ref"), version: 9}, policy: world.repo.searchPolicy()},
		{name: "an index judged before the network's newest statement", index: content, policy: "an earlier statement's chain"},
	} {
		client.searchIndexes.forget(world.repo.repoId)
		counted.count = 0
		if world.repo.rgIndexAt(t.Context(), nil, listing.RefId, listing.HeadVersion, query, c.git, true) != nil {
			t.Fatalf("%s: a device that searched nothing before holds one", c.name)
		}
		left := indexNewMergeWinners()
		client.searchIndexes.get(t.Context(), evsIndexCacheKey{content: content, index: c.index, policy: c.policy}, 1<<20, time.Minute,
			func() (any, int64) { return left, 1 })
		if held := world.repo.rgIndexAt(t.Context(), nil, listing.RefId, listing.HeadVersion, query, c.git, true); held == nil || held.winners != left {
			t.Fatalf("%s: the one an earlier search left is not used", c.name)
		}
		if world.repo.rgIndexAt(t.Context(), nil, listing.RefId, listing.HeadVersion+1, query, c.git, true) != nil {
			t.Fatalf("%s: it answers for another head", c.name)
		}
		if counted.count != 0 {
			t.Fatalf("%s: %d requests to a store out of reach", c.name, counted.count)
		}

		// a search whose listing came from this device's own copy takes it
		access := world.access(false)
		if c.git {
			access.Repos[0].Remote.RefMode = "git"
		}
		ref, _, err := access.operand("ur://fixture/repo")
		if err != nil {
			t.Fatal(err)
		}
		if err := ref.open(t.Context(), &rgArgs{}, &SearchQuery{}); err != nil {
			t.Fatal(err)
		}
		ref.offline, ref.coverage = true, "as of 12:00, 1 minute ago"
		if err := ref.open(t.Context(), &rgArgs{}, query); err != nil {
			t.Fatal(err)
		}
		if ref.candidates == nil || ref.candidates.winners != left {
			t.Fatalf("%s: a search with the store away goes by %+v", c.name, ref.candidates)
		}
		if c.policy != world.repo.searchPolicy() {
			counted.count = 0
			if online := world.repo.rgIndexAt(t.Context(), nil, listing.RefId, listing.HeadVersion, query, c.git, false); online != nil && online.winners == left || counted.count == 0 {
				t.Fatalf("%s: a search that reaches the store goes by it after %d requests", c.name, counted.count)
			}
		}
	}
}

// A search asks the index about every file it visits: the first file of a directory brings the versions of the next ones
// with it, so the rest cost no request, and each keeps its own verdict.
func TestRgEvsVerifiedVersionsComeTogether(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	names := []string{"a.txt", "b.txt", "c.txt", "d.txt"}
	for _, name := range names {
		world.write(t, name, "omega\n", false)
	}
	// c.txt is a link, which the search that names files without a match must be able to tell
	if _, err := world.writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{
		{Path: "c.txt", Mode: EvsGitModeSymlink, Content: strings.NewReader("omega\n")},
	}}); err != nil {
		t.Fatal(err)
	}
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
		content: content, refKey: make([]byte, 32), refId: listing.RefId, version: listing.HeadVersion, query: query, chunkBytes: 65536, winners: indexNewMergeWinners(),
		ahead: func(name string, count int) []string { return names[slices.Index(names, name)+1:] },
	}
	// the index holds c.txt, at the version its one push wrote, without the words asked for: a new path's versions start
	// past the ref's own, so the file says which
	written, err := world.repo.ReadHead(t.Context(), &EvsReadArgs{Path: "c.txt"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	key, err := indexDocKey(candidates.refKey, candidates.refId, []byte("c.txt"), 0)
	if err != nil {
		t.Fatal(err)
	}
	keys := indexTrigrams([]byte("omega"))
	candidates.winners.consider(&indexMergeCandidate{kind: indexEntryFull, key: key, version: written.Version, keys: keys, row: &indexRow{
		docKind: indexDocFile, locator: "c.txt", byteCount: uint64(len("omega\n")), trigramCount: uint64(len(keys)),
	}})
	counted := &rgCountingHandler{handler: world.writer.server}
	world.reader.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: counted})
	for index, name := range names {
		if _, excluded := candidates.excludes(t.Context(), name, false); excluded != (name == "c.txt") {
			t.Errorf("%s excluded %t", name, excluded)
		}
		if index == 0 && counted.count == 0 {
			t.Fatal("the versions were read from nowhere")
		}
		if index == 0 {
			counted.count = 0
		}
	}
	if counted.count != 0 {
		t.Errorf("%d requests for files read with the first", counted.count)
	}

	// the next search at that head asks evs for none of them, whichever file it comes to first
	headOf := func(version uint64) *evsFileVersionHead {
		pin, found, err := world.reader.client.pins.Pin(world.repo.repoId, listing.RefId)
		if err != nil || !found || pin.Version != version {
			t.Fatalf("the pin is %+v, not version %d: %v", pin, version, err)
		}
		return &evsFileVersionHead{repoId: world.repo.repoId, refId: listing.RefId, version: version, chain: pin.Chain}
	}
	search := func(version uint64, needsTrust bool, excluded string) int {
		t.Helper()
		next := *candidates
		next.version, next.head, next.verdicts = version, headOf(version), nil
		counted.count = 0
		for _, name := range names {
			info, ruledOut := next.excludes(t.Context(), name, needsTrust)
			if ruledOut != (name == excluded) || needsTrust && ruledOut && (info == nil || info.Version != written.Version || info.Mode != EvsGitModeSymlink || info.Provenance == nil) {
				t.Errorf("at version %d %s excluded %t with %+v", version, name, ruledOut, info)
			}
		}
		return counted.count
	}
	if first, second := search(listing.HeadVersion, false, "c.txt"), search(listing.HeadVersion, false, "c.txt"); first == 0 || second != 0 {
		t.Errorf("the first search at a head made %d requests, the second %d", first, second)
	}
	// one that must know who wrote a file asks once more, and then no more
	if first, second := search(listing.HeadVersion, true, "c.txt"), search(listing.HeadVersion, true, "c.txt"); first == 0 || second != 0 {
		t.Errorf("the first search for each file's writer made %d requests, the second %d", first, second)
	}
	// a push moves the head: every file is asked about again, and the one it changed is ruled out no more
	world.write(t, "c.txt", "alpha\n", false)
	moved, err := world.repo.List(t.Context(), &EvsReadArgs{Fresh: true})
	if err != nil || moved.HeadVersion <= listing.HeadVersion {
		t.Fatalf("the head after a push: %+v, %v", moved, err)
	}
	if first, second := search(moved.HeadVersion, false, ""), search(moved.HeadVersion, false, ""); first == 0 || second != 0 {
		t.Errorf("the first search after the push made %d requests, the second %d", first, second)
	}
}

// The versions kept of a ref are its newest head's, and a new ref's come before another's past the bound.
func TestEvsFileVersionCacheKeepsTheNewestHead(t *testing.T) {
	cache := newEvsFileVersionCache()
	repoId, refId, otherId := NewId(), NewId(), NewId()
	head := func(refId Id, version uint64) evsFileVersionHead {
		return evsFileVersionHead{repoId: repoId, refId: refId, version: version, chain: [32]byte{byte(version)}}
	}
	held := func(head evsFileVersionHead, path string) bool {
		_, ok := cache.get(head, path)
		return ok
	}
	cache.put(head(refId, 4), "a", evsFileVersion{file: true, version: 2}, 2)
	cache.put(head(refId, 3), "b", evsFileVersion{file: true, version: 1}, 2)
	if !held(head(refId, 4), "a") || held(head(refId, 3), "b") || held(head(refId, 3), "a") {
		t.Error("an older head's answer took a newer one's place")
	}
	forked := head(refId, 4)
	forked.chain[0] += 1
	if held(forked, "a") {
		t.Error("an answer held for another history of the same version")
	}
	cache.put(head(refId, 5), "a", evsFileVersion{file: true, version: 5}, 2)
	if version, ok := cache.get(head(refId, 5), "a"); !ok || version.version != 5 || held(head(refId, 4), "a") || cache.count != 1 {
		t.Errorf("after the head moved the cache holds %+v of %d", version, cache.count)
	}
	cache.put(head(refId, 5), "b", evsFileVersion{}, 2)
	cache.put(head(refId, 5), "c", evsFileVersion{}, 2)
	if held(head(refId, 5), "c") || !held(head(refId, 5), "b") || cache.count != 2 {
		t.Errorf("past the bound the cache holds %d", cache.count)
	}
	cache.put(head(otherId, 1), "a", evsFileVersion{}, 2)
	if !held(head(otherId, 1), "a") || held(head(refId, 5), "a") || cache.count != 1 {
		t.Errorf("another ref's answer found no room among %d", cache.count)
	}
}

// A search that names the files without a match takes the index's word for a file it rules out. The same word about a link
// names nothing: a link is no file of its own, and a search that opens each file passes over it too.
func TestRgEvsIndexedLinkIsNoFileWithoutMatch(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	ctx, client := t.Context(), world.reader.client
	world.write(t, "a.txt", "omega\n", false)
	world.writer.server.know("link.txt")
	if _, err := world.writer.repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{
		{Path: "link.txt", Mode: EvsGitModeSymlink, Content: strings.NewReader("a.txt")},
	}}); err != nil {
		t.Fatal(err)
	}
	listing, err := world.repo.List(ctx, &EvsReadArgs{})
	if err != nil {
		t.Fatal(err)
	}
	pin, found, err := client.pins.Pin(world.repo.repoId, listing.RefId)
	if err != nil || !found {
		t.Fatalf("no pin: %v", err)
	}
	repoKey, err := client.args.Gkm.CurrentRepoKey(ctx, world.repo.repoId)
	if err != nil {
		t.Fatal(err)
	}
	refKey, err := indexRefKey(repoKey)
	if err != nil {
		t.Fatal(err)
	}
	// the index at this head as an earlier search left it: both without the word asked for
	winners := indexNewMergeWinners()
	for name, text := range map[string]string{"a.txt": "omega\n", "link.txt": "a.txt"} {
		written, err := world.repo.ReadHead(ctx, &EvsReadArgs{Path: name}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		key, err := indexDocKey(refKey, listing.RefId, []byte(name), 0)
		if err != nil {
			t.Fatal(err)
		}
		keys := indexTrigrams([]byte(text))
		winners.consider(&indexMergeCandidate{kind: indexEntryFull, key: key, version: written.Version, keys: keys, row: &indexRow{
			docKind: indexDocFile, locator: name, byteCount: uint64(len(text)), trigramCount: uint64(len(keys)),
		}})
	}
	head := evsFileVersionHead{repoId: world.repo.repoId, refId: listing.RefId, version: listing.HeadVersion, chain: pin.Chain}
	policy := world.repo.searchPolicy()
	client.searchIndexes.get(ctx, evsIndexCacheKey{content: head, index: head, policy: policy}, client.settings.SearchIndexCacheByteCount,
		client.settings.SearchIndexKeepTimeout, func() (any, int64) { return winners, winners.byteCount() })
	if client.searchIndexes.held(head) != any(winners) {
		t.Fatal("the search has no index to ask")
	}
	out, err := world.access(false).Search(ctx, &RgArgs{Args: []string{"--files-without-match", "alpha", "ur://fixture/repo"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "ur://fixture/repo/a.txt\n"; out.Text != want {
		t.Errorf("the files without a match are %q, want %q", out.Text, want)
	}
}
