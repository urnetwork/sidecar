//go:build !ios_extension && !sidecar_http

// The laid out names a find passes over, against the names as they are.
package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A small workspace to find in, its clock fixed.
func newTestFileNames(t *testing.T, files ...string) *harnessWorkspace {
	t.Helper()
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{Clock: fixedClock{at: time.Unix(978307200, 0)}, CapByteCount: 4 * 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { workspace.Remove() })
	for _, name := range files {
		if _, err := workspace.WriteFile(name, []byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	return workspace
}

// The lines of one find over sets, as every caller prints them.
func testFileFindLines(t *testing.T, settings *FileFindSettings, args FileFindArgs, access *fileFindAccess, now time.Time, sets ...*fileNameSet) []string {
	t.Helper()
	out, err := findFileNames(t.Context(), args, settings, now, sets, access)
	if err != nil {
		t.Fatal(err)
	}
	return out.Lines()
}

// The mask only spares a pass the names that cannot match. For any query that ranks a name, the name passes.
func TestFileNamesMaskPassesEveryMatch(t *testing.T) {
	names := []string{"docs/plan.md", "Finance/Q3-notes.md", "résumé/Übersicht.txt", "данные/отчёт 2026.csv", "a_b+c/ΔT.dat", "scans/receipt-0412.pdf"}
	for _, name := range names {
		folded := fileFoldName(name)
		mask := fileNameMask(folded.full)
		for _, word := range append([]string{"q3 notes", "0412 receipt", "rprt", "resume"}, names...) {
			query := newFileQuery(fileFold(word))
			if tier, _ := fileNameRank(name, folded, query); tier != 0 && mask&query.mask != query.mask {
				t.Errorf("the mask holds %q back from %q, which matches at tier %d", name, word, tier)
			}
		}
	}
	if fileFold("Q3-Notes (final).MD") != "q3 notes final md" {
		t.Errorf("the fold gives %q", fileFold("Q3-Notes (final).MD"))
	}
	for _, text := range []string{"Q3-Notes (final).MD", "  a//B__c.txt ", "", "...", "x"} {
		plain, ok := fileFoldAscii(text)
		normalized, err := indexNormalize([]byte(text))
		if !ok || err != nil || plain != strings.TrimSpace(string(normalized)) {
			t.Errorf("%q folds to %q, and normalizer 1 gives %q (%v)", text, plain, normalized, err)
		}
	}
}

// Names written, moved and removed after a layout was made are found as they are now, and the layout is not made
// again for a few of them.
func TestFileNamesLayoutFollowsChanges(t *testing.T) {
	files := []string{"kept.md"}
	for i := range 40 {
		files = append(files, fmt.Sprintf("data/row-%02d.csv", i))
	}
	workspace := newTestFileNames(t, files...)
	settings := DefaultFileFindSettings()
	find := func(query string) []string {
		t.Helper()
		return testFileFindLines(t, settings, FileFindArgs{Query: query}, &fileFindAccess{}, time.Unix(978307200, 0), workspace.names.findSet(settings))
	}
	if lines := find("kept"); !slices.Equal(lines, []string{"kept.md — name: kept.md"}) {
		t.Fatalf("the layout holds %q", lines)
	}
	layout := workspace.names.layout
	if _, err := workspace.WriteFile("added.md", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if lines := find("added"); !slices.Equal(lines, []string{"added.md — name: added.md"}) {
		t.Errorf("a file written since gives %q", lines)
	}
	if workspace.names.layout != layout {
		t.Error("one new name laid out the whole workspace again")
	}
	settings.ChangedNameCount = 0
	for i := range 4 {
		if _, err := workspace.WriteFile(fmt.Sprintf("more-%d.md", i), []byte("new")); err != nil {
			t.Fatal(err)
		}
	}
	if lines := find("more"); len(lines) != 4 {
		t.Errorf("four files written since give %q", lines)
	}
	if workspace.names.layout == layout {
		t.Error("the layout stays though more than its bound changed")
	}
}

// An ignored folder past its bound is found once by its own name, with its count. A search with a path in it lists
// what it holds, and a changed ignore file moves the names in or out.
func TestFileNamesIgnoredFolder(t *testing.T) {
	workspace := newTestFileNames(t, ".gitignore", "report.md", "node_modules/a/report.md", "node_modules/b/report.md", "node_modules/b/index.js", "build/report.md")
	if _, err := workspace.WriteFile(".gitignore", []byte("node_modules/\nbuild/\n")); err != nil {
		t.Fatal(err)
	}
	workspace.names.memoryGitRoot(".", true)
	settings := DefaultFileFindSettings()
	settings.IgnoredEntryCount = 3
	now := time.Unix(978307200, 0)
	lines := testFileFindLines(t, settings, FileFindArgs{Query: "report.md"}, &fileFindAccess{}, now, workspace.names.findSet(settings))
	want := []string{
		"report.md — name: report.md",
		"node_modules/ — ignored folder, 3 files, its own name indexed",
		"1 ignored",
		"  build/report.md — name: report.md",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("the folders give %q, want %q", lines, want)
	}
	inside, held := workspace.names.findSetUnder("node_modules", settings)
	if !held {
		t.Fatal("the ignored folder has no names of its own")
	}
	lines = testFileFindLines(t, settings, FileFindArgs{Pattern: "*.md"}, &fileFindAccess{}, now, inside)
	if !slices.Equal(lines, []string{"a/report.md", "b/report.md"}) {
		t.Errorf("a find in the ignored folder gives %q", lines)
	}
	if _, held := workspace.names.findSetUnder("report.md", settings); held {
		t.Error("a file stands as a folder to search under")
	}
	if _, err := workspace.WriteFile(".gitignore", []byte("build/\n")); err != nil {
		t.Fatal(err)
	}
	lines = testFileFindLines(t, settings, FileFindArgs{Query: "report.md"}, &fileFindAccess{}, now, workspace.names.findSet(settings))
	if len(lines) != 5 || !slices.Contains(lines, "node_modules/a/report.md — name: report.md") {
		t.Errorf("once the folder is no longer ignored the find gives %q", lines)
	}
}

// A file is found by the names it had, the newest few of them, until it takes one again.
func TestFileNamesFormer(t *testing.T) {
	file := &FileName{Path: "a.md"}
	for _, name := range []string{"b.md", "c.md", "d.md"} {
		next := &FileName{Path: name}
		next.movedFrom(file, 2)
		file = next
	}
	if !slices.Equal(file.Former, []string{"c.md", "b.md"}) {
		t.Errorf("after three moves the file was %q", file.Former)
	}
	back := &FileName{Path: "c.md"}
	back.movedFrom(file, 2)
	if !slices.Equal(back.Former, []string{"d.md", "b.md"}) {
		t.Errorf("back at an old name the file was %q", back.Former)
	}
	row := &fileCandidate{file: &FileName{Path: "2026/q3-budget-final.md", Kind: "file", FileId: NewId(), Former: []string{"2026/q3-budget.md", "inbox/scratch.md"}}, folded: fileFoldName("2026/q3-budget-final.md")}
	set := newFileNameSet(fileScope{where: 3, deviceId: NewId()}, "/home/dana/notes/", row)
	find := func(query string) []string {
		t.Helper()
		return testFileFindLines(t, DefaultFileFindSettings(), FileFindArgs{Query: query}, &fileFindAccess{}, time.Unix(978307200, 0), set)
	}
	if lines := find("scratch"); !slices.Equal(lines, []string{"/home/dana/notes/2026/q3-budget-final.md — renamed from inbox/scratch.md"}) {
		t.Errorf("the name from another folder gives %q", lines)
	}
	if lines := find("q3-budget.md"); !slices.Equal(lines, []string{"/home/dana/notes/2026/q3-budget-final.md — renamed from q3-budget.md"}) {
		t.Errorf("the old name gives %q", lines)
	}
	if lines := find("q3-budget-final"); !slices.Equal(lines, []string{"/home/dana/notes/2026/q3-budget-final.md — name: q3-budget-final.md"}) {
		t.Errorf("the name now gives %q", lines)
	}
}
