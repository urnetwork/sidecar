//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The index at the fixture's head as an earlier search left it, with a row for each of files.
func indexRgEvsFixture(t *testing.T, world *rgEvsFixture, files map[string]string) {
	t.Helper()
	ctx, client := t.Context(), world.reader.client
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
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	winners := indexNewMergeWinners()
	for name, content := range files {
		text, indexed := indexSniff([]byte(content), DefaultIndexFormatSettings())
		if !indexed {
			t.Fatalf("the index takes no text from %s", name)
		}
		folded, err := normalizer.normalize(text)
		if err != nil {
			t.Fatal(err)
		}
		written, err := world.repo.ReadHead(ctx, &EvsReadArgs{Path: name}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		key, err := indexDocKey(refKey, listing.RefId, []byte(name), 0)
		if err != nil {
			t.Fatal(err)
		}
		keys := indexTrigrams(folded)
		winners.consider(&indexMergeCandidate{kind: indexEntryFull, key: key, version: written.Version, keys: keys, row: &indexRow{
			docKind: indexDocFile, locator: name, byteCount: uint64(len(content)), trigramCount: uint64(len(keys)),
		}})
	}
	head := evsFileVersionHead{repoId: world.repo.repoId, refId: listing.RefId, version: listing.HeadVersion, chain: pin.Chain}
	policy := world.repo.searchPolicy()
	client.searchIndexes.get(ctx, evsIndexCacheKey{content: head, index: head, policy: policy}, client.settings.SearchIndexCacheByteCount,
		client.settings.SearchIndexKeepTimeout, func() (any, int64) { return winners, winners.byteCount() })
	if client.searchIndexes.held(head, policy) != any(winners) {
		t.Fatal("the search has no index to ask")
	}
}

// What --json's summary counts.
type testRgJsonCounts struct {
	SearchCount        uint64 `json:"searches"`
	MatchedSearchCount uint64 `json:"searches_with_match"`
	SearchedByteCount  uint64 `json:"bytes_searched"`
}

// The counts of the last line of a finished --json search, and what stands after it.
func readTestRgJsonCounts(t *testing.T, access *RgAccess, args ...string) (testRgJsonCounts, string) {
	t.Helper()
	out, err := access.Search(t.Context(), &RgArgs{Args: append(append([]string{"--json"}, args...), "ur://fixture/repo")})
	if err != nil {
		t.Fatalf("rg %q: %v", args, err)
	}
	at := strings.Index(out.Text, `{"data":{"elapsed_total":`)
	if at < 0 {
		t.Fatalf("rg %q printed no summary: %q", args, out.Text)
	}
	line, rest, _ := strings.Cut(out.Text[at:], "\n")
	var summary struct {
		Data struct {
			Stats testRgJsonCounts `json:"stats"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(line), &summary); err != nil {
		t.Fatal(err)
	}
	return summary.Data.Stats, rest
}

// --json's summary counts a file the index rules out as searched, with its size in the tree, and reads none of them: a
// call that may read the one candidate's 8 bytes and no more is not stopped. A link is no file, one past
// --max-filesize is not searched, and a file whose text is shorter than its bytes is the one whose count the index
// cannot tell (DESIGN-COMPUTE §32.4, Narrowing's counts row).
func TestRgEvsJsonCountsFilesTheIndexRulesOut(t *testing.T) {
	const match, plain, marked, wide = "orchard\n", "nothing here\n", "\xef\xbb\xbfmarked\n", "\xff\xfew\x00i\x00d\x00e\x00\n\x00"
	files := map[string]string{"a.txt": match, "b.txt": strings.Repeat(plain, 40), "c.txt": marked, "wide.txt": wide}
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	for name, text := range files {
		world.write(t, name, text, false)
	}
	world.writer.server.know("link.txt")
	if _, err := world.writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{
		{Path: "link.txt", Mode: EvsGitModeSymlink, Content: strings.NewReader("b.txt")},
	}}); err != nil {
		t.Fatal(err)
	}

	const whole, texts = uint64(8 + 520 + 10 + 12), uint64(8 + 520 + 7 + 5)
	check := func(what string, want testRgJsonCounts, args ...string) {
		t.Helper()
		if got, rest := readTestRgJsonCounts(t, world.access(false), args...); got != want || rest != "" {
			t.Errorf("%s, rg %q counted %+v and said %q, want %+v", what, args, got, rest, want)
		}
	}
	// as ripgrep counts, which reads them all
	check("without an index", testRgJsonCounts{SearchCount: 4, MatchedSearchCount: 1, SearchedByteCount: texts}, "orchard")
	check("without an index", testRgJsonCounts{SearchCount: 4, SearchedByteCount: texts}, "no such word")

	files["link.txt"] = "b.txt"
	indexRgEvsFixture(t, world, files)
	check("with the index", testRgJsonCounts{SearchCount: 4, MatchedSearchCount: 1, SearchedByteCount: whole}, "orchard")
	check("with the index", testRgJsonCounts{SearchCount: 4, SearchedByteCount: whole}, "no such word")
	check("with the index", testRgJsonCounts{SearchCount: 2, MatchedSearchCount: 1, SearchedByteCount: 528}, "-g", "{a,b}.txt", "orchard")
	check("with the index", testRgJsonCounts{SearchCount: 3, MatchedSearchCount: 1, SearchedByteCount: whole - 520}, "--max-filesize", "100", "orchard")
	check("with the index", testRgJsonCounts{SearchCount: 4, MatchedSearchCount: 1, SearchedByteCount: whole}, "--ur-max-read=8", "orchard")
}

// An untrusted writer's file without a match counts as searched whether the index ruled it out or a read did. One with a
// match is withheld and named by the notice alone.
func TestRgEvsJsonCountsUntrustedFilesWithoutAMatch(t *testing.T) {
	files := map[string]string{"a.txt": "orchard\n", "foreign.txt": "nothing here\n", "withheld.txt": "an orchard\n"}
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	for name, text := range files {
		world.write(t, name, text, name != "a.txt")
	}
	access := world.access(false)
	access.Taint = func(context.Context) error { return nil }
	access.Mark = func(context.Context, HarnessMark) error { return nil }
	want := testRgJsonCounts{SearchCount: 2, MatchedSearchCount: 1, SearchedByteCount: 8 + 13}
	check := func(what string) {
		t.Helper()
		if got, rest := readTestRgJsonCounts(t, access, "orchard"); got != want || !strings.Contains(rest, "1 files from untrusted writers matched and are withheld") {
			t.Errorf("%s it counted %+v and said %q, want %+v", what, got, rest, want)
		}
	}
	check("without an index")
	indexRgEvsFixture(t, world, files)
	check("with the index")
}
