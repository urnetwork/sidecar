//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"testing"
)

func testFileVersions(texts ...string) []*harnessFileVersion {
	versions := []*harnessFileVersion{}
	for i := len(texts) - 1; 0 <= i; i-- {
		version := &harnessFileVersion{version: uint64(i + 1), time: "2026-11-0" + string(rune('1'+i)) + "T09:00:00Z", text: &texts[i]}
		if texts[i] == "deleted" {
			version.removed, version.text = true, nil
		}
		versions = append(versions, version)
	}
	return versions
}

// A history says of each version what it changed, with its first lines, and how one of them is read whole.
func TestHistoryTextSaysWhatEachVersionChanged(t *testing.T) {
	versions := testFileVersions("# Shed\n- lamp\n- rope\n\nSpare:\n- two, in the box\n- one, lent\n", "# Shed\n- lamp\n- rope\n\nSpare:\n- two, in the box\n- one, lent\n",
		"# Shed\n- lamp\n- rope\n", "deleted", "# Shed\n- lamp\n- rope\n", "# Shed\n- lamp\n- cord\n")
	want := `/evs/shed/my list.md has 7 versions, the newest first:
6  2026-11-06T09:00:00Z  1 line changed
     3 - "- rope"
     3 + "- cord"
5  2026-11-05T09:00:00Z  new, 3 lines
4  2026-11-04T09:00:00Z  deleted
3  2026-11-03T09:00:00Z  took out lines 4 to 7, the end of the file:
     5 - "Spare:"
     6 - "- two, in the box"
     7 - "- one, lent"
2  2026-11-02T09:00:00Z  the same text
1  2026-11-01T09:00:00Z
and 1 older one
the file as it was before version 3: ur evs read '/evs/shed/my list.md' --version 2
to put back what version 3 took out, and keep all that came since: ur evs undo '/evs/shed/my list.md' --version 3`
	if got := harnessHistoryText("/evs/shed/my list.md", versions, 1, DefaultHarnessNoteSettings()); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := harnessHistoryText("/evs/shed/a.md", testFileVersions("a\n"), 0, DefaultHarnessNoteSettings()); got != "/evs/shed/a.md has 1 version, 1 of 2026-11-01T09:00:00Z. No older one is kept" {
		t.Error(got)
	}
	versions = testFileVersions("a\n", "b\n")
	versions[1].text = nil
	if got := harnessHistoryText("/evs/shed/a.md", versions, 0, DefaultHarnessNoteSettings()); got != "/evs/shed/a.md has 2 versions, the newest first:\n2  2026-11-02T09:00:00Z\n1  2026-11-01T09:00:00Z  new\nthe file as it was before version 2: ur evs read /evs/shed/a.md --version 1\nto undo what version 2 did, and keep all that came since: ur evs undo /evs/shed/a.md --version 2" {
		t.Error(got)
	}
	// one that is gone is read as it was, and nothing of it is undone
	if got := harnessHistoryText("/evs/shed/a.md", testFileVersions("a\n", "b\n", "deleted"), 0, DefaultHarnessNoteSettings()); !strings.HasSuffix(got, "\nthe file as it was before version 2: ur evs read /evs/shed/a.md --version 1") {
		t.Error(got)
	}
}

func testOlderText(name string, versions []*harnessFileVersion, settings *HarnessNoteSettings) string {
	if said := harnessOlderTextOf(name, versions, settings); said != nil {
		return said.text
	}
	return ""
}

// Beside a read stands the newest version that took lines out which aren't there now, or only that older ones are kept.
func TestOlderTextNamesTheVersionThatTookLinesOut(t *testing.T) {
	const start, end = "/evs/shed/a.md, 2 lines, version ", ". What each version changed: ur evs history /evs/shed/a.md"
	for _, one := range []struct {
		versions []*harnessFileVersion
		want     string
	}{
		{testFileVersions("a\nb\n"), ""},
		{testFileVersions("a\nb\n", "a\nb\n"), ""},
		{testFileVersions("a\nb\nc\nd\n", "a\nb\n", "a\ne\n"), start + "3 of 2026-11-03. Version 2 took out 2 lines, from \"c\" on" + end},
		{testFileVersions("a\nb\n\nc\n", "a\nb\n"), start + "2 of 2026-11-02. It took out 1 line, \"c\"" + end},
		// what came back isn't gone
		{testFileVersions("a\nb\n", "a\n", "a\nb\n"), start + "3 of 2026-11-03, and 2 older ones are kept: ur evs history /evs/shed/a.md"},
		{testFileVersions("a\nc\n", "a\nb\n"), start + "2 of 2026-11-02, and an older one is kept: ur evs history /evs/shed/a.md"},
	} {
		if got := testOlderText("/evs/shed/a.md", one.versions, DefaultHarnessNoteSettings()); got != one.want {
			t.Errorf("got\n%s\nwant\n%s", got, one.want)
		}
	}
	// numbers go on from the repository's own, so the versions of a file that came later begin above 1
	younger := testFileVersions("a\n", "b\n", "a\nc\n", "a\nb\n")
	younger[2].isAbsent, younger[2].text = true, nil
	if got := testOlderText("/evs/shed/a.md", younger[:3], DefaultHarnessNoteSettings()); got != start+"4 of 2026-11-04, and an older one is kept: ur evs history /evs/shed/a.md" {
		t.Error(got)
	}
	if got := testOlderText("/evs/shed/a.md", append(testFileVersions("a\n", "a\nb\n")[:1], &harnessFileVersion{version: 1, isAbsent: true}), DefaultHarnessNoteSettings()); got != "" {
		t.Error(got)
	}
	own := testFileVersions("a\nb\nc\n", "a\nb\n")
	own[0].isOwn = true
	if got := testOlderText("/evs/shed/a.md", own, DefaultHarnessNoteSettings()); got != "" {
		t.Error(got)
	}
	hidden := testFileVersions("a\nb\nc\n", "a\nb\n")
	hidden[1].text = nil
	if got := testOlderText("/evs/shed/a.md", hidden, DefaultHarnessNoteSettings()); got != start+"2 of 2026-11-02, and an older one is kept: ur evs history /evs/shed/a.md" {
		t.Error(got)
	}
}
