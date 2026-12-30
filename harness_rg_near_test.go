//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

type testNearFile struct {
	content    string
	provenance *EvsPushProvenance
}

// One pinned ref of files by name.
type testNearRepo struct {
	id    Id
	files map[string]*testNearFile
	reads []string
}

func (self *testNearRepo) List(context.Context, *EvsReadArgs) (*EvsListing, error) {
	listing := &EvsListing{RefId: self.id, HeadVersion: 4}
	for _, name := range slices.Sorted(maps.Keys(self.files)) {
		listing.Entries = append(listing.Entries, &EvsListEntry{Name: []byte(name), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
	}
	return listing, nil
}

func (self *testNearRepo) ReadHead(_ context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	file := self.files[args.Path]
	self.reads = append(self.reads, args.Path)
	info := &EvsFileInfo{RefId: self.id, HeadVersion: 4, Version: 1, Provenance: file.provenance}
	if gate, ok := out.(interface {
		admitEvsContent(context.Context, *EvsFileInfo) error
	}); ok {
		if err := gate.admitEvsContent(context.Background(), info); err != nil {
			return nil, err
		}
	}
	_, err := io.WriteString(out, file.content)
	return info, err
}

func newTestNearRepo() *testNearRepo {
	own := &EvsPushProvenance{}
	return &testNearRepo{id: NewId(), files: map[string]*testNearFile{
		"denied.md":  {content: "a blue ladder that nobody may read\n", provenance: own},
		"foreign.md": {content: "a stranger's blue ladder\n", provenance: &EvsPushProvenance{Tainted: true}},
		"limited.md": {content: "blue ladder of a connected service\n", provenance: &EvsPushProvenance{LimitedUse: true}},
		"list.md":    {content: "# Shed\n- one lamp, blue, for the porch\n", provenance: own},
		"paint.md":   {content: "blue paint\nbrushes from Orin\n", provenance: own},
	}}
}

func (self *testNearRepo) allow(ref string, name string) bool {
	return ref == "branch" && name != "denied.md"
}

// A search of evs in vain says what is near of what its caller may read and was shown: nothing of a file that it may not
// read or that was withheld from it, no mark and no taint, and nothing at all where nobody asked for it.
func TestRgNearKeepsToWhatTheCallerReads(t *testing.T) {
	const target = "ur://example/repo@branch"
	repo := newTestNearRepo()
	delete(repo.files, "limited.md")
	marks, taints := 0, 0
	access := &RgAccess{Now: time.Unix(1000, 0), Repos: []*RgRepo{{Reader: repo, Remote: EvsRepoRemote{Url: "ur://example/repo"}, Allow: repo.allow}},
		Taint: func(context.Context) error { taints += 1; return nil }, Mark: func(context.Context, HarnessMark) error { marks += 1; return nil }}
	run := func(in *RgArgs) string {
		t.Helper()
		out, err := access.Search(t.Context(), in)
		if err != nil || out.ExitCode != 1 {
			t.Fatalf("%q: %+v %v", in.Args, out, err)
		}
		return out.Text
	}
	near := `[sidecar] Nothing holds "blue ladder". The nearest of 2 files searched:
  ` + target + `/list.md:2  1 of 2 words: blue   "- one lamp, blue, for the porch"
  ` + target + `/paint.md:1  1 of 2 words: blue   "blue paint"
[sidecar] Files that hold each word: blue 2, ladder 0
`
	for _, in := range []*RgArgs{{Args: []string{"blue ladder", target}}, {Args: []string{"-r", "blue ladder", target}, Grep: true}} {
		plain := run(in)
		in.Near = true
		if text := run(in); strings.Contains(plain, "Nothing holds") || text != plain+near {
			t.Errorf("%q: got\n%s\nwant\n%s beside\n%s", in.Args, text, near, plain)
		}
	}
	// nor where they are included, which taints the run as it always did
	if text := run(&RgArgs{Args: []string{"--ur-untrusted=include", "red ladder", target}, Near: true}); strings.Contains(text, "stranger") || strings.Contains(text, "foreign") || taints == 0 {
		t.Errorf("included: %s", text)
	}
	for _, args := range [][]string{{"-q", "blue ladder"}, {"--json", "blue ladder"}, {"-v", "."}, {"--files-without-match", "."}} {
		if out, err := access.Search(t.Context(), &RgArgs{Args: append(args, target), Near: true}); err != nil || strings.Contains(out.Text, "Nothing holds") {
			t.Errorf("%q: %+v %v", args, out, err)
		}
	}
	if marks != 0 {
		t.Errorf("%d marks", marks)
	}
}

// Of the files that an index ruled out, those that have most of the words' letters are read, and none that would mark or
// taint the run.
func TestRgNearReadsWhatTheIndexRuledOut(t *testing.T) {
	repo := newTestNearRepo()
	for _, name := range []string{"a.md", "b.md", "c.md"} {
		repo.files[name] = &testNearFile{content: "nothing of the kind\n", provenance: &EvsPushProvenance{}}
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	query, err := searchRequestQuery(t.Context(), &SearchRequest{Regex: true, Text: "blue ladder"}, normalizer)
	if err != nil {
		t.Fatal(err)
	}
	candidates := &rgIndexCandidates{refKey: make([]byte, 32), refId: repo.id, query: query, chunkBytes: 1024, winners: indexNewMergeWinners(), verdicts: map[string]rgIndexVerdict{}}
	marks := 0
	access := &RgAccess{Repos: []*RgRepo{{Reader: repo, Allow: repo.allow}}, Mark: func(context.Context, HarnessMark) error { marks += 1; return nil }}
	directory := &rgEvsDirectory{dir: ".", ref: &rgEvsRef{repo: access.Repos[0], access: access, ref: []byte("branch"), refId: repo.id, head: 4, args: &rgArgs{}, query: query,
		candidates: candidates, listed: map[string][]rgWalkEntry{}, names: map[string]rgEvsName{}}}
	tool := &harnessRgTool{settings: DefaultHarnessSettings(), search: defaultHarnessRgSettings(), access: access, nearAccess: access, near: true}
	near := tool.nearOf(t.Context(), []string{"blue ladder"}, false, false, &rgArgs{Paths: []string{"/evs/shed"}}, &rgWalkPlan{roots: []rgWalkDirectory{directory}})
	near.settings.FileCount = 4
	for name, file := range repo.files {
		if !repo.allow("branch", name) {
			continue
		}
		key, err := indexDocKey(candidates.refKey, candidates.refId, []byte(name), 0)
		if err != nil {
			t.Fatal(err)
		}
		keys := indexTrigrams([]byte(file.content))
		if name == "foreign.md" || name == "limited.md" {
			// two of one line with a line's end between them, which the search itself doesn't find
			keys = indexTrigrams([]byte("blue ladde ladder"))
		}
		row := &indexRow{docKind: indexDocFile, locator: name, byteCount: uint64(len(file.content)), trigramCount: uint64(len(keys))}
		candidates.winners.consider(&indexMergeCandidate{kind: indexEntryFull, key: key, version: 1, row: row, keys: keys})
	}
	for _, name := range slices.Sorted(maps.Keys(repo.files)) {
		if repo.allow("branch", name) {
			candidates.verdicts[name] = candidates.verdict(name, &evsFileVersion{file: true, version: 1, byteCount: len(repo.files[name].content)}, false)
			near.rules(directory, rgWalkFile{HeldPath: name, DisplayPath: "/evs/shed/" + name})
		}
	}
	output := &harnessRgOutput{remaining: 4096}
	tool.sayNear(t.Context(), near, output)
	want := `[sidecar] Nothing holds "blue ladder". The nearest of 2 files read, of 7 searched:
  /evs/shed/list.md:2  1 of 2 words: blue   "- one lamp, blue, for the porch"
  /evs/shed/paint.md:1  1 of 2 words: blue   "blue paint"
[sidecar] Of those read, files that hold each word: blue 2, ladder 0
`
	if got := output.near; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	slices.Sort(repo.reads)
	if marks != 0 || len(repo.reads) > 4 || slices.Contains(repo.reads, "denied.md") {
		t.Errorf("%d marks, read %q", marks, repo.reads)
	}
}

// A line that holds what the caller may not be shown is no part of it, and neither is a pattern that does.
func TestRgNearShowsNoSecret(t *testing.T) {
	repo := newTestNearRepo()
	delete(repo.files, "limited.md")
	repo.files["paint.md"].content = "blue daemon-credential\n"
	access := &RgAccess{Now: time.Unix(1000, 0), Repos: []*RgRepo{{Reader: repo, Remote: EvsRepoRemote{Url: "ur://example/repo"}, Allow: repo.allow}},
		Secret: func(text []byte) bool { return strings.Contains(string(text), "daemon-credential") }}
	for pattern, want := range map[string]bool{"blue ladder": true, "blue daemon-credential ladder": false} {
		out, err := access.Search(t.Context(), &RgArgs{Args: []string{pattern, "ur://example/repo@branch"}, Near: true})
		if err != nil || strings.Contains(out.Text, "daemon") || strings.Contains(out.Text, "Nothing holds") != want {
			t.Errorf("%q: %+v %v", pattern, out, err)
		}
	}
}

// What a search in vain costs over 200 files of 200 lines, with what is near and without.
func BenchmarkRgInVain(b *testing.B) {
	repo := &testNearRepo{id: NewId(), files: map[string]*testNearFile{}}
	for i := range 200 {
		repo.files[fmt.Sprintf("shelf-%03d.md", i)] = &testNearFile{content: strings.Repeat("- one lamp, blue, for the porch\n- rope and twine from Orin\n", 100), provenance: &EvsPushProvenance{}}
	}
	access := &RgAccess{Now: time.Unix(1000, 0), Repos: []*RgRepo{{Reader: repo, Remote: EvsRepoRemote{Url: "ur://example/repo"}, Allow: repo.allow}}}
	for _, near := range []bool{false, true} {
		b.Run(fmt.Sprintf("near=%t", near), func(b *testing.B) {
			for b.Loop() {
				repo.reads = nil
				out, err := access.Search(b.Context(), &RgArgs{Args: []string{"blue ladder", "ur://example/repo@branch"}, Near: near})
				if err != nil || out.ExitCode != 1 {
					b.Fatalf("%+v %v", out, err)
				}
			}
		})
	}
}
