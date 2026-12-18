//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// SCRUB-16. The authorized workspace remains unchanged while lines,
// file names and diagnostics reach the reader through the live check.
package sidecar

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A private decision applies on the next invocation, even on a tool
// the harness created before that decision. No file or index is renamed.
func TestScrubRgDisplay(t *testing.T) {
	list := newTestRedactionList(t, nil, 96)
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"orchard.txt": "word orchard\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	agent.harness.liveCheck.list = func() *RedactionList { return list }
	read := func() string {
		return harnessRgTestCall(t, agent, "-F", "word", "orchard.txt").text
	}
	if read() != "word orchard\n" {
		t.Fatal("unexpected source")
	}
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	for _, result := range []string{
		read(),
		harnessRgTestCall(t, agent, "--files").text,
		harnessRgTestCall(t, agent, "-F", "word", "orchard-missing.txt").text,
	} {
		if strings.Contains(result, "orchard") || !strings.Contains(result, "[REDACTED:") {
			t.Fatal("an rg result bypassed the live check")
		}
	}
	list = newTestRedactionList(t, &testRedactionListStore{fail: ErrSidecarStoreLocked}, 97)
	if read() != "[REDACTED:list-unavailable]" {
		t.Fatal("disclosed through a locked list")
	}
	separate := harnessRgTestAgent(t, workspace, nil)
	if harnessRgTestCall(t, separate, "-F", "word", "orchard.txt").text != "word orchard\n" {
		t.Fatal("changed the file or crossed a user boundary")
	}
}

// A previously admitted EVS scope still takes the current daemon's
// decisions on each call. A protected credential remains a refusal.
func TestScrubRgEvsDisplay(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "orchard.txt", "word orchard\n", false)
	access := world.access(false)
	list := newTestRedactionList(t, nil, 99)
	access.Redactor = newTestRedactor(t)
	access.Redactor.SetList(list, func() bool { return true })
	query := &RgArgs{Args: []string{"-H", "word", "ur://fixture/repo"}}
	original, err := access.Search(t.Context(), query)
	if err != nil || original.ExitCode != 0 || !strings.Contains(original.Text, "orchard.txt:word orchard") {
		t.Fatal("could not read signed fixture")
	}
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	masked, err := access.Search(t.Context(), query)
	if err != nil || masked.ExitCode != 0 || strings.Contains(masked.Text, "orchard") || strings.Count(masked.Text, "[REDACTED:") != 2 {
		t.Fatal("unmasked EVS path or line")
	}
	separate, err := world.access(false).Search(t.Context(), query)
	if err != nil || original.Text != separate.Text {
		t.Fatal("changed the authorized original")
	}
	access.Secret = func(text []byte) bool { return strings.Contains(string(text), "orchard") }
	if refused, err := access.Search(t.Context(), query); refused != nil || !errors.Is(err, errHarnessDesignSecret) {
		t.Fatal("masked instead of refusing an independently protected credential")
	}
}
