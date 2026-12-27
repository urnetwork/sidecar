package conformance

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The initial three, listed before a live run could be made (DESIGN.md §16.7; owner item 14). Each leaves this list as
// its session lands; nothing joins it.
var installListPending = []string{"claude", "codex", "grok"}

// One synthetic session under root, with a payload for each name in events and an expected entry for each in expected.
func writeInstallListSession(t *testing.T, root, harness, version string, manifest map[string]string, events, expected []string) {
	t.Helper()
	directory := filepath.Join(root, harness, version)
	if err := os.MkdirAll(filepath.Join(directory, "events"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, value any) {
		t.Helper()
		content, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if manifest != nil {
		write("manifest.json", manifest)
	}
	for _, name := range events {
		write(filepath.Join("events", name), map[string]string{"synthetic": "event"})
	}
	listed := []map[string]string{}
	for _, name := range expected {
		listed = append(listed, map[string]string{"file": name})
	}
	write("expected.json", listed)
}

// A listed harness stands on a whole live session of its own and on nothing else, and a refusal names every harness
// that lacks one.
func TestInstallListNeedsLiveSessions(t *testing.T) {
	live := func(harness, version string) map[string]string {
		return map[string]string{"harness": harness, "version": version, "recorded": InstallListRecordedLive}
	}
	root := t.TempDir()
	events := []string{"01-start.json", "02-end.json"}
	writeInstallListSession(t, root, "proven", "1.2.3", live("proven", "1.2.3"), events, events)
	// an older design fixture beside the live session takes nothing from it
	writeInstallListSession(t, root, "proven", "docs-2026-12-01",
		map[string]string{"harness": "proven", "version": "docs-2026-12-01", "recorded": "design"}, events, events)
	writeInstallListSession(t, root, "design", "docs-2026-12-01",
		map[string]string{"harness": "design", "version": "docs-2026-12-01", "recorded": "design"}, events, events)
	writeInstallListSession(t, root, "relabeled", "docs-2026-12-01", live("relabeled", "docs-2026-12-01"), events, events)
	writeInstallListSession(t, root, "borrowed", "1.2.3", live("proven", "1.2.3"), events, events)
	writeInstallListSession(t, root, "short", "1.2.3", live("short", "1.2.3"), events[:1], events)
	writeInstallListSession(t, root, "silent", "1.2.3", live("silent", "1.2.3"), nil, nil)
	writeInstallListSession(t, root, "unsigned", "1.2.3", nil, events, events)

	if err := CheckInstallList(root, []string{"proven"}); err != nil {
		t.Fatalf("a live session was refused: %v", err)
	}
	for harness, reason := range map[string]string{
		"absent":    "no session directory",
		"design":    "is not a live recording",
		"relabeled": "names no pinned version",
		"borrowed":  "has another session's manifest",
		"short":     "does not hold exactly the events it lists",
		"silent":    "lists no expected event",
		"unsigned":  "has no manifest",
		"../proven": "not a harness's name",
	} {
		err := CheckInstallList(root, []string{"proven", harness})
		if !errors.Is(err, ErrInstallListEvidence) || !strings.Contains(err.Error(), harness+": ") || !strings.Contains(err.Error(), reason) ||
			strings.Contains(err.Error(), "proven: ") && harness != "../proven" {
			t.Errorf("%s: %v, want %q", harness, err, reason)
		}
	}
	findings, err := InstallListFindings(root, []string{"absent", "proven", "design"})
	if err != nil || len(findings) != 2 || findings[0].Harness != "absent" || findings[1].Harness != "design" {
		t.Fatalf("findings %v, %v", findings, err)
	}
}

// Every harness this release offers has a live session, but for the initial three, whose missing evidence is reported
// open and never as a pass.
func TestReleaseInstallListEvidence(t *testing.T) {
	listed := sidecar.DefaultSidecarSettings().Ingest.InstallHarnesses
	findings, err := InstallListFindings(filepath.Join("..", "..", "testdata", "harness"), listed)
	if err != nil {
		t.Fatal(err)
	}
	open := []string{}
	for _, finding := range findings {
		if !slices.Contains(installListPending, finding.Harness) {
			t.Errorf("ur install offers a harness without live evidence: %s", finding)
			continue
		}
		open = append(open, finding.Harness)
		t.Logf("open: %s", finding)
	}
	for _, harness := range installListPending {
		if slices.Contains(listed, harness) && !slices.Contains(open, harness) {
			t.Errorf("%s has its live session: take it out of installListPending", harness)
		}
	}
}
