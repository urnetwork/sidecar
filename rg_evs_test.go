//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// In-memory pinned refs. No process, live holder or user workspace is used.
package sidecar

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The test reader records reads and can advance one head between calls.
type testRgRef struct {
	id      Id
	head    uint64
	pin     uint64
	listed  int
	reads   []string
	now     time.Time
	include bool
	tainted bool
}

// Deliberately return unsorted rows. No ignored directory is opened.
func (self *testRgRef) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	self.listed++
	if string(args.RefName) != "branch" {
		return nil, errHarnessDesignNotAllowed
	}
	return &EvsListing{RefId: self.id, HeadVersion: self.head, Entries: []*EvsListEntry{
		{Name: []byte("b.txt"), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE},
		{Name: []byte("denied.txt"), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE},
		{Name: []byte("foreign.txt"), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE},
		{Name: []byte("a.txt"), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE},
	}, Offline: &EvsOfflineRead{CachedAt: self.now.Add(-time.Minute)}}, nil
}

// Fail a read that bypasses the caller's gate.
func (self *testRgRef) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if self.include && !self.tainted || !args.Provenance || args.Path == "denied.txt" {
		return nil, errHarnessDesignNotAllowed
	}
	self.reads = append(self.reads, args.Path)
	data := "first\nneedle\n"
	if int64(len(data)) > args.MaxByteCount {
		return nil, ErrEvsReadTooLarge
	}
	if _, err := io.WriteString(out, data); err != nil {
		return nil, err
	}
	return &EvsFileInfo{RefId: self.id, HeadVersion: self.pin, Version: 1, Provenance: &EvsPushProvenance{Tainted: args.Path == "foreign.txt"}}, nil
}

// The --files path must use only this snapshot.
func (self *testRgRef) RgFileNames(ctx context.Context, ref []byte, git bool, visit func(string, string, uint64, bool, bool)) (Id, uint64, string, error) {
	visit("a.txt", "file", 1, false, false)
	visit("ignored.txt", "file", 1, false, true)
	visit("b.md", "file", 1, false, false)
	visit("denied.txt", "file", 1, false, false)
	return self.id, self.head, "", nil
}

// Exercise the shared entry point, including all sorting, taint, output
// and permission checks above the reader seam.
func TestRgEvsPinnedReadAndTrust(t *testing.T) {
	root := "ur://example/repo"
	target := root + "@branch"
	reader := &testRgRef{id: NewId(), head: 4, pin: 4, now: time.Unix(1000, 0)}
	access := &RgAccess{Now: reader.now, Repos: []*RgRepo{{Reader: reader, Remote: EvsRepoRemote{Url: root}, Allow: func(ref, name string) bool { return ref == "branch" && name != "denied.txt" }}}, Taint: func(context.Context) error { reader.tainted = true; return nil }}
	run := func(argv ...string) (*RgResult, error) { return access.Search(t.Context(), &RgArgs{Args: argv}) }
	// the network's canonical id names the repo as its label does, and the answer keeps the name that was asked
	access.Repos[0].IdUrl = "ur://id/repo"
	byId, err := run("--files", "-g", "*.txt", access.Repos[0].IdUrl+"@branch")
	if err != nil || byId.Text != access.Repos[0].IdUrl+"@branch/a.txt\n" {
		t.Fatalf("by the canonical id %+v, %v", byId, err)
	}
	names, err := run("--files", "-g", "*.txt", target)
	if err != nil || names.Text != target+"/a.txt\n" || reader.listed != 0 || len(reader.reads) != 0 {
		t.Fatalf("names %+v, %v", names, err)
	}
	out, err := run("-n", "needle", target)
	if err != nil || !strings.HasPrefix(out.Text, target+"/a.txt:2:needle\n"+target+"/b.txt:2:needle\n") || strings.Contains(out.Text, "foreign.txt") || !strings.Contains(out.Text, "withheld") || !strings.Contains(out.Text, "[sidecar] searched "+root+" as of "+reader.now.Add(-time.Minute).Format("15:04")+", 1 minute ago: this device can't reach its store.\n") || !slices.Equal(reader.reads, []string{"a.txt", "b.txt", "foreign.txt"}) {
		t.Fatalf("held %+v, reads %q, %v", out, reader.reads, err)
	}
	reader.include = true
	out, err = run("--ur-untrusted=include", "needle", target)
	if err != nil || !out.Untrusted || !reader.tainted || !strings.Contains(out.Text, HarnessUntrustedBegin) || !strings.Contains(out.Text, "foreign.txt") {
		t.Fatalf("included %+v, %v", out, err)
	}
	reader.include = false
	out, err = run("--ur-max-read=1", "needle", target)
	if err != nil || out.Stop != harnessRgReadLimit ||
		!strings.Contains(out.Text, "[sidecar] rg stopped at its 1 B read limit on this device: 3 of 3 files not searched. Narrow the paths, -g or -t, use a longer literal, or raise --ur-max-read.\n") {
		t.Fatalf("limit %+v, %v", out, err)
	}
	// a budget the first file spends whole: the two after it are the ones not searched
	out, err = run("--ur-max-read=13", "needle", target)
	if err != nil || out.ExitCode != 0 || !strings.HasPrefix(out.Text, target+"/a.txt:needle\n") || !strings.Contains(out.Text, "2 of 3 files not searched") {
		t.Fatalf("spent %+v, %v", out, err)
	}
	// a refused flag names every flag this command takes, and the next call works
	out, err = run("-P", "needle", target)
	if err != nil || out.ExitCode != 2 || !strings.HasPrefix(out.Text, "not supported by ur rg: -P; supported: ") || !strings.Contains(out.Text, "-e, --regexp=PATTERN") || !strings.Contains(out.Text, "--count-matches") {
		t.Fatalf("refused %+v, %v", out, err)
	}
	reader.pin++
	if _, err := run("needle", target); err == nil {
		t.Fatal("mixed heads")
	}
	if _, err := run("needle", "workspace"); err == nil {
		t.Fatal("external caller opened a host path")
	}
}

// A conjunctive pattern may span two chunks. A newer tombstone, a
// missing chunk or an old version must cause the file to be read.
func TestRgEvsChunkUnionAndMask(t *testing.T) {
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	query, err := searchRequestQuery(t.Context(), &SearchRequest{Regex: true, Text: "alpha.*omega"}, normalizer)
	if err != nil {
		t.Fatal(err)
	}
	candidates := &rgIndexCandidates{refKey: make([]byte, 32), refId: NewId(), query: query, chunkBytes: 10, winners: indexNewMergeWinners()}
	put := func(chunk uint32, text string, version uint64, kind indexEntryKind) {
		key, err := indexDocKey(candidates.refKey, candidates.refId, []byte("a"), chunk)
		if err != nil {
			t.Fatal(err)
		}
		keys := indexTrigrams([]byte(text))
		row := &indexRow{docKind: indexDocFile, locator: "a", byteCount: 12, chunk: uint64(chunk), trigramCount: uint64(len(keys))}
		candidates.winners.consider(&indexMergeCandidate{kind: kind, key: key, version: version, row: row, keys: keys})
	}
	put(0, "alpha", 1, indexEntryFull)
	if candidates.excludesVersion("a", 1, 12) {
		t.Fatal("missing chunk excluded")
	}
	put(1, "omega", 1, indexEntryFull)
	if candidates.excludesVersion("a", 1, 12) {
		t.Fatal("match across chunks excluded")
	}
	put(0, "alpha", 2, indexEntryFull)
	put(1, "other", 2, indexEntryFull)
	if !candidates.excludesVersion("a", 2, 12) || candidates.excludesVersion("a", 3, 12) {
		t.Fatal("version coverage")
	}
	put(1, "", 2, indexEntryTombstone)
	if candidates.excludesVersion("a", 2, 12) {
		t.Fatal("masked chunk excluded")
	}
}

// A deterministic product of expressions and text fixtures checks the
// one-sided invariant for unsafe boundaries, case and alternative seams.
func TestRgEvsRequiredRunsNeverLoseMatches(t *testing.T) {
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"", "(?i)", "^"} {
		for _, pattern := range []string{"ab(c|d)", "(?:alpha|beta).+", "alpha.*omega", "foo(?:bar)?", "日本語", "caf[eé]", "hello👋world", "[a-z]+", "a.*b", "foo|."} {
			compiled, err := rgCompilePatterns(t.Context(), &rgArgs{Patterns: []string{prefix + pattern}}, defaultRgPatternSettings())
			if err != nil {
				t.Fatal(err)
			}
			query, err := rgIndexQuery(normalizer, compiled)
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{"ABC", "abc", "abd", "ALPHA OMEGA", "alpha and omega", "beta abc", "foo", "foobar", "日本語", "CAFÉ", "hello👋world", "foo\nbar"} {
				hit := false
				if err := compiled.scan(t.Context(), []byte(text), func(rgPatternHit) bool { hit = true; return false }); err != nil {
					t.Fatal(err)
				}
				if !hit {
					continue
				}
				folded, err := normalizer.normalize([]byte(text))
				if err != nil {
					t.Fatal(err)
				}
				if !rgIndexMayMatch(query, indexTrigrams(folded)) {
					t.Fatalf("dropped %q against %q", text, prefix+pattern)
				}
			}
		}
	}
}

// grep -i and rg's byte patterns rule files out by the index as rg -i does, and never one that matches.
func TestRgEvsByteClassesNarrow(t *testing.T) {
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	keysOf := func(text string) indexKeySet {
		folded, err := normalizer.normalize([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return indexTrigrams(folded)
	}
	gnu, err := rgCompileGnuPatterns(t.Context(), []string{"parse_loud"}, rgGnuPatternOptions{IgnoreCase: true}, defaultRgPatternSettings(), defaultRgGnuSettings())
	if err != nil {
		t.Fatal(err)
	}
	expressions := []*rgCompiledPatterns{{expression: gnu.expression, program: gnu}}
	for _, pattern := range []string{"(?i-u)parse_loud", "(?-u)[p]arse_[l-m]oud|(?-u)PARSE_LOUD"} {
		compiled, err := rgCompilePatterns(t.Context(), &rgArgs{Patterns: []string{pattern}}, defaultRgPatternSettings())
		if err != nil {
			t.Fatal(err)
		}
		expressions = append(expressions, compiled)
	}
	for index, compiled := range expressions {
		query, err := rgIndexQuery(normalizer, compiled)
		if err != nil {
			t.Fatal(err)
		}
		if query.Empty() || rgIndexMayMatch(query, keysOf("fn parse_quiet() {}")) {
			t.Fatalf("pattern %d rules nothing out", index)
		}
		for _, text := range []string{"fn parse_loud() {}", "FN PARSE_LOUD() {}"} {
			if !rgIndexMayMatch(query, keysOf(text)) {
				t.Fatalf("pattern %d rules out %q, which matches", index, text)
			}
		}
	}
}

// A native network receives the two aliases by default. A hosted grep
// preserves GNU formatting and a single pin without a checkout.
func TestRgEvsGnuAlias(t *testing.T) {
	for _, name := range []string{"rg", "grep"} {
		spec := harnessNetworkSearchSpecs[name]
		if spec == nil || !spec.BuiltIn || spec.Name != name {
			t.Fatalf("missing tool %s", name)
		}
	}
	reader := &testRgRef{id: NewId(), head: 4, pin: 4, now: time.Unix(1000, 0)}
	access := &RgAccess{Now: reader.now, Repos: []*RgRepo{{Reader: reader, Remote: EvsRepoRemote{Url: "ur://example/repo"}, Allow: func(ref, name string) bool { return ref == "branch" && name != "denied.txt" }}}}
	tool := &harnessRgTool{settings: DefaultHarnessSettings(), search: defaultHarnessRgSettings(), access: access}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{})
	out, err := tool.grep(harnessGrepTestContext(t, workspace), []byte(`{"args":["-rn","need","ur://example/repo@branch"]}`), defaultRgGnuSettings())
	if err != nil || !strings.Contains(out.Text, "ur://example/repo@branch/a.txt:2:needle") || !strings.Contains(out.Text, "withheld") || strings.Contains(out.Text, "foreign.txt") || reader.listed != 1 {
		t.Fatalf("gnu %+v %v", out, err)
	}
}

// Device caps, missing mark authority and ignore flags apply even to
// metadata-only listings. Help resolves no operand.
func TestRgEvsPrivateNamesAndBudget(t *testing.T) {
	settings := DefaultRgReadSettings()
	for _, item := range []struct {
		platform string
		limit    int64
	}{{platform: "android", limit: 16 * 1024 * 1024}, {platform: "ios", limit: 16 * 1024 * 1024}, {platform: "js", limit: 8 * 1024 * 1024}, {platform: "linux", limit: 64 * 1024 * 1024}} {
		if got, err := settings.budget(item.platform, 0); err != nil || got != item.limit {
			t.Fatalf("budget %d %v", got, err)
		}
		if _, err := settings.budget(item.platform, uint64(item.limit)*4+1); err == nil {
			t.Fatal("oversized budget")
		}
	}
	// the app's host says it runs on a phone, whatever system the app was built for
	if got, err := (&RgAccess{Mobile: true}).readBudget(&rgArgs{}); err != nil || got != settings.MobileByteCount {
		t.Fatalf("a phone's budget %d %v", got, err)
	}
	remote := "ur://example/repo"
	reader := &testRgRef{id: NewId(), head: 1, pin: 1}
	repo := &RgRepo{Reader: reader, Remote: EvsRepoRemote{Url: remote}, Private: true, Allow: func(ref, name string) bool { return true }}
	access := &RgAccess{Repos: []*RgRepo{repo}}
	run := func(args ...string) (*RgResult, error) { return access.Search(t.Context(), &RgArgs{Args: args}) }
	if help, err := run("--help"); err != nil || !strings.Contains(help.Text, "--ur-untrusted") {
		t.Fatalf("help %+v %v", help, err)
	}
	if _, err := run("--files", remote); err == nil {
		t.Fatal("missing private mark")
	}
	private := false
	access.Mark = func(ctx context.Context, mark HarnessMark) error { private = mark == HarnessMarkPrivate; return nil }
	got, err := run("--files", "--no-ignore", remote)
	if err != nil || !private || reader.listed != 0 || !strings.Contains(got.Text, "ignored.txt") {
		t.Fatalf("marked %+v %v", got, err)
	}
}
