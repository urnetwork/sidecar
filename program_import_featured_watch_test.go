//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The daily look at the featured repositories (program_import_featured_watch.go).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// The digest's hex, as the list spells it.
func testFeaturedSha256(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// The only inventory is a synthetic release. Tests never contact a public
// host, invoke a scanner or run a command from either revision.
func testProgramFeaturedScan(t *testing.T) (ProgramFeaturedSource, ProgramFeaturedObservation, time.Time) {
	t.Helper()
	day := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	pin := ProgramFeaturedSource{Name: "fixture", Repository: "example/review", Commit: strings.Repeat("b", 40)}
	files := []ProgramFeaturedLeaf{
		{Path: "LICENSE", Mode: "100644", Sha256: testFeaturedSha256([]byte("MIT License\n"))},
		{Path: "skills/fixture/SKILL.md", Mode: "100644", Sha256: testFeaturedSha256([]byte("Test skill\n"))},
		{Path: "skills/fixture/tools/check", Mode: "100755", Sha256: testFeaturedSha256([]byte("Test executable\n"))},
	}
	pin.TreeSha256 = "1c2544033a687e079ac84c54e75717bc7eaa8718426621d7f706b8b6beebb74b"
	entry := ProgramFeaturedObservation{Name: pin.Name, Repository: pin.Repository, Date: day.Format(time.DateOnly), DefaultCommit: pin.Commit,
		Pinned: files, Current: append([]ProgramFeaturedLeaf{}, files...), Signals: []string{}}
	for _, name := range []string{"mcp", "skills"} {
		entry.Scans = append(entry.Scans, ProgramFeaturedScan{Scanner: name, Version: "fixture-1", Date: entry.Date, Commit: pin.Commit, TreeSha256: pin.TreeSha256})
	}
	return pin, entry, day
}

// Each change to a repository is queued for a person, and only a security
// finding, an owner change or a dead repository suggests a delisting.
func TestProgramFeaturedScanDailyDiff(t *testing.T) {
	pin, entry, day := testProgramFeaturedScan(t)
	run := func() []ProgramFeaturedReviewItem {
		t.Helper()
		data, err := json.Marshal([]ProgramFeaturedObservation{entry})
		if err != nil {
			t.Fatal(err)
		}
		result, err := ReviewProgramFeaturedSkills(data, []ProgramFeaturedSource{pin}, day)
		if err != nil || result == nil {
			t.Fatalf("incomplete review %v", err)
		}
		return result
	}
	if len(run()) != 0 {
		t.Fatal("unchanged entry")
	}
	entry.DefaultCommit = strings.Repeat("a", 40)
	entry.Current[0].Sha256 = testFeaturedSha256([]byte("different"))
	if got := run(); len(got) != 1 || got[0].Reason != "" || !got[0].LicenceChanged || len(got[0].Changed) != 1 || got[0].Changed[0] != "LICENSE" {
		t.Fatalf("licence triggered action %v", got)
	}
	entry.Scans[0].Security = true
	if got := run(); len(got) != 1 || got[0].Reason != "security" || got[0].Pin != pin.Commit || !got[0].LicenceChanged {
		t.Fatalf("missing pinned advisory %v", got)
	}
	entry.Scans[0].Security = false
	for _, signal := range []string{"new-binary", "new-install-script", "advisory", "popularity-jump", "look-alikes", "directory-removal", "owner-changed", "renamed", "dead-repository"} {
		entry.Signals = []string{signal}
		expected := "security"
		if signal == "owner-changed" || signal == "renamed" {
			expected = "ownership"
		}
		if signal == "dead-repository" {
			entry.DefaultCommit = ""
			entry.Current = []ProgramFeaturedLeaf{}
			expected = signal
		}
		if got := run(); len(got) != 1 || got[0].Reason != expected {
			t.Fatalf("%s %v", signal, got)
		}
	}
}

// Reject invalid or incomplete evidence before answering even a partial queue.
func TestProgramFeaturedScanRefusesIncomplete(t *testing.T) {
	for name, change := range map[string]func(*ProgramFeaturedObservation){
		"other source":        func(e *ProgramFeaturedObservation) { e.Repository = "other/review" },
		"other commit":        func(e *ProgramFeaturedObservation) { e.Scans[0].Commit = strings.Repeat("1", 40) },
		"stale scanner":       func(e *ProgramFeaturedObservation) { e.Scans[0].Date = "2026-12-17" },
		"missing scanner":     func(e *ProgramFeaturedObservation) { e.Scans = e.Scans[:1] },
		"duplicate scanner":   func(e *ProgramFeaturedObservation) { e.Scans[0] = e.Scans[1] },
		"wrong pinned tree":   func(e *ProgramFeaturedObservation) { e.Pinned[2].Mode = "100644" },
		"unexpected drift":    func(e *ProgramFeaturedObservation) { e.Current[2].Mode = "100644" },
		"missing head":        func(e *ProgramFeaturedObservation) { e.Current = nil },
		"licence signal":      func(e *ProgramFeaturedObservation) { e.Signals = []string{"licence"} },
		"duplicate path":      func(e *ProgramFeaturedObservation) { e.Current = append(e.Current, e.Current[2]) },
		"invalid path":        func(e *ProgramFeaturedObservation) { e.Current[1].Path = "../repo" },
		"surviving dead head": func(e *ProgramFeaturedObservation) { e.Signals = []string{"dead-repository"} },
	} {
		pin, entry, day := testProgramFeaturedScan(t)
		change(&entry)
		data, err := json.Marshal([]ProgramFeaturedObservation{entry})
		if err != nil {
			t.Fatal(err)
		}
		if queue, err := ReviewProgramFeaturedSkills(data, []ProgramFeaturedSource{pin}, day); !errors.Is(err, ErrProgramFeaturedScan) || queue != nil {
			t.Errorf("%s %v", name, err)
		}
	}
	pin, entry, day := testProgramFeaturedScan(t)
	data, err := json.Marshal([]ProgramFeaturedObservation{entry})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		[]byte("null"), []byte("[]"),
		bytes.Replace(data, []byte("{"), []byte(`{"member_id":"private",`), 1),
		bytes.Replace(data, []byte("{"), []byte(`{"name":"fixture",`), 1),
		append(data, []byte("[]")...),
	} {
		if queue, err := ReviewProgramFeaturedSkills(bad, []ProgramFeaturedSource{pin}, day); err == nil || queue != nil {
			t.Error("accepted invalid evidence")
		}
	}
}
