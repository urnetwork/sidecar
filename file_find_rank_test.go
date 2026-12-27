//go:build !ios_extension && !sidecar_http

// What orders matches within a find (§39.7, §39.11), and what each line says.
package sidecar

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A Thursday, whose last week holds the Thursday before.
var testFileNow = time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)

// One file in a set, with the id a link names it by.
func newTestFileRow(name string, changed time.Time) *fileCandidate {
	return &fileCandidate{file: &FileName{Path: name, Kind: "file", FileId: NewId(), ChangedSeconds: changed.Unix()}, folded: fileFoldName(name)}
}

// A turn's link to a workspace file.
func newTestFileTurnLink(device Id, row *fileCandidate, kind, who uint32) *protocol.FileLink {
	link := &protocol.FileLink{Kind: kind, Who: who, Where: 2, SidecarId: device.Bytes(), FileId: row.file.FileId.Bytes(), Path: row.file.Path}
	if who == 2 {
		// an agent's link names it, or no reader takes the link
		link.AgentId = NewId().Bytes()
	}
	return link
}

// Exact names come first. Among them the folder of the search leads, then the file its person opened last, and
// hidden files stand below their count. A match by the name of a file outranks one by its folder.
func TestFileFindOwnThenLastUsedThenHidden(t *testing.T) {
	device := NewId()
	scope := fileScope{where: 2, deviceId: device}
	old := testFileNow.AddDate(0, -2, 0)
	short, opened := newTestFileRow("a/report.md", old), newTestFileRow("clients/north/report.md", old)
	hidden, inFolder := newTestFileRow(".report.md", old), newTestFileRow("report-archive/notes.md", old)
	fuzzy, starts := newTestFileRow("old/rprt.md", old), newTestFileRow("report-2025.md", old)
	hidden.file.Hidden = true
	mine := newTestFileRow("app/very/deep/report.md", old)
	set := newFileNameSet(scope, "", short, opened, hidden, inFolder, fuzzy, starts)
	own := newFileNameSet(fileScope{where: 3, deviceId: device}, "/home/dana/app/", mine)
	own.own = true
	access := &fileFindAccess{person: true, turns: []*fileTurn{{seconds: testFileNow.AddDate(0, 0, -1).Unix(), links: []*protocol.FileLink{newTestFileTurnLink(device, opened, 7, 1)}}}}
	lines := testFileFindLines(t, DefaultFileFindSettings(), FileFindArgs{Query: "report.md"}, access, testFileNow, set, own)
	want := []string{
		"/home/dana/app/app/very/deep/report.md — name: report.md",
		"clients/north/report.md — name: report.md, you opened it yesterday",
		"a/report.md — name: report.md",
		"report-2025.md — name: report-2025.md",
		"report-archive/notes.md — name: notes.md",
		"1 hidden",
		"  .report.md — name: .report.md",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("the find gives\n%q\nwant\n%q", lines, want)
	}
	lines = testFileFindLines(t, DefaultFileFindSettings(), FileFindArgs{Query: "rprt"}, access, testFileNow, set, own)
	if len(lines) == 0 || lines[0] != "old/rprt.md — name: rprt.md" {
		t.Errorf("a stem gives %q, wanted its own file ahead of the looser ones", lines)
	}
}

// Words a person used for a file find it by the day they used them, in the person's own spelling, and a file its
// name and its history both give ranks above either alone.
func TestFileFindByWhatItWasCalled(t *testing.T) {
	device := NewId()
	scope := fileScope{where: 2, deviceId: device}
	called := newTestFileRow("finance/2026-q3.md", testFileNow.AddDate(0, 0, -7))
	both := newTestFileRow("finance/budget-notes.md", testFileNow.AddDate(0, 0, -7))
	named := newTestFileRow("old/budget-notes.md", testFileNow)
	set := newFileNameSet(scope, "", called, both, named)
	asked := &fileTurn{session: "call-notes", user: "Write up the Q3 budget notes from the call, please", agent: "Done.",
		seconds: testFileNow.AddDate(0, 0, -7).Unix(), links: []*protocol.FileLink{newTestFileTurnLink(device, called, 4, 2), newTestFileTurnLink(device, both, 2, 2)}}
	access := &fileFindAccess{person: true, turns: []*fileTurn{asked}}
	find := func(query string, access *fileFindAccess) []string {
		t.Helper()
		return testFileFindLines(t, DefaultFileFindSettings(), FileFindArgs{Query: query}, access, testFileNow, set)
	}
	lines := find("my Q3 budget notes", access)
	if len(lines) == 0 || lines[0] != `finance/2026-q3.md — you called it "the Q3 budget notes" on Dec 3, in call-notes` {
		t.Errorf("her words give %q", lines)
	}
	lines = find("budget notes last week", access)
	want := []string{
		`finance/budget-notes.md — call-notes read it on Dec 3 when you asked for "budget notes"`,
		"old/budget-notes.md — name: budget-notes.md",
		`finance/2026-q3.md — you called it "budget notes" on Dec 3, in call-notes`,
	}
	if !slices.Equal(lines, want) {
		t.Errorf("the words with a week give\n%q\nwant\n%q", lines, want)
	}
	asked.seconds = testFileNow.AddDate(0, 0, -30).Unix()
	if lines = find("budget notes last week", access); slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, "finance/2026") }) {
		t.Errorf("a turn from another week still gives %q", lines)
	}
	// a tainted run's turn is counted, and tells nothing unless the caller includes it
	asked.seconds, asked.tainted = testFileNow.AddDate(0, 0, -7).Unix(), true
	out, err := findFileNames(t.Context(), FileFindArgs{Query: "Q3 budget notes"}, DefaultFileFindSettings(), testFileNow, []*fileNameSet{set}, access)
	if err != nil || len(out.Files) != 0 || out.Withheld != 2 {
		t.Errorf("a tainted turn gives %+v, %v", out, err)
	}
	access.untrusted = true
	out, err = findFileNames(t.Context(), FileFindArgs{Query: "Q3 budget notes", Untrusted: "include"}, DefaultFileFindSettings(), testFileNow, []*fileNameSet{set}, access)
	if err != nil || len(out.Files) != 2 || out.Withheld != 0 {
		t.Errorf("with untrusted included a tainted turn gives %+v, %v", out, err)
	}
}

// A file whose own path is a secret stays out of the count of withheld files too, since a count of one says it is there.
func TestFileFindCountsNoHiddenPath(t *testing.T) {
	device := NewId()
	secret := newTestFileRow("keys/hunter2.md", testFileNow)
	plain := newTestFileRow("finance/2026.md", testFileNow)
	set := newFileNameSet(fileScope{where: 2, deviceId: device}, "", secret, plain)
	set.deny = func(name string) bool { return strings.Contains(name, "hunter2") }
	access := &fileFindAccess{person: true, turns: []*fileTurn{{session: "call-notes", user: "Write up the budget", tainted: true, seconds: testFileNow.Unix(),
		links: []*protocol.FileLink{newTestFileTurnLink(device, secret, 4, 2), newTestFileTurnLink(device, plain, 4, 2)}}}}
	out, err := findFileNames(t.Context(), FileFindArgs{Query: "budget"}, DefaultFileFindSettings(), testFileNow, []*fileNameSet{set}, access)
	if err != nil || len(out.Files) != 0 || out.Withheld != 1 {
		t.Errorf("a find of an untrusted turn's words gives %+v, %v", out, err)
	}
}

// The time order holds the newest first, still with hidden files last. The bound is one list with a count of the rest.
func TestFileFindTimeOrderAndBound(t *testing.T) {
	rows := []*fileCandidate{}
	for i, name := range []string{"report-a.md", "b/report.md", "report-c.md"} {
		rows = append(rows, newTestFileRow(name, testFileNow.AddDate(0, 0, i-10)))
	}
	hidden := newTestFileRow(".report.md", testFileNow)
	hidden.file.Hidden = true
	set := newFileNameSet(fileScope{where: 2, deviceId: NewId()}, "", append(rows, hidden)...)
	lines := testFileFindLines(t, DefaultFileFindSettings(), FileFindArgs{Query: "report", Sort: "time"}, &fileFindAccess{}, testFileNow, set)
	want := []string{"report-c.md — name: report-c.md", "b/report.md — name: report.md", "report-a.md — name: report-a.md", "1 hidden", "  .report.md — name: .report.md"}
	if !slices.Equal(lines, want) {
		t.Errorf("by time the find gives %q", lines)
	}
	out, err := findFileNames(t.Context(), FileFindArgs{Query: "report", Limit: 2}, DefaultFileFindSettings(), testFileNow, []*fileNameSet{set}, &fileFindAccess{})
	if err != nil || len(out.Files) != 2 || out.Remaining != 2 || out.Hidden != 1 {
		t.Errorf("a bound of two gives %+v, %v", out, err)
	}
}

// A count as a line shows it.
func TestFileCountGroupsDigits(t *testing.T) {
	for count, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 40000: "40,000", 1234567: "1,234,567"} {
		if got := fileCount(count); got != want {
			t.Errorf("%d reads %q, want %q", count, got, want)
		}
	}
}
