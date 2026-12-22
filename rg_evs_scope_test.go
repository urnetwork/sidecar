//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// The test store signs and seals its own pushes. A separate reader
// verifies the records with its own pins, just like a second device.
package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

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
	reader.client.EnableFormat2Reader()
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

// Counts the requests a handler serves.
type rgCountingHandler struct {
	handler http.Handler
	count   int
}

func (self *rgCountingHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	self.count += 1
	self.handler.ServeHTTP(writer, request)
}

// A search asks the index about every file it visits: the first file of a directory brings the versions of the next ones
// with it, so the rest cost no request, and each keeps its own verdict.
func TestRgEvsVerifiedVersionsComeTogether(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	names := []string{"a.txt", "b.txt", "c.txt", "d.txt"}
	for _, name := range names {
		world.write(t, name, "omega\n", false)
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
}
