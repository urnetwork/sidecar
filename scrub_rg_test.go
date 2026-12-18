//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// SCRUB-16. The authorized workspace remains unchanged while lines,
// file names and diagnostics reach the reader through the live check.
package sidecar

import (
	"strings"
	"testing"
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
