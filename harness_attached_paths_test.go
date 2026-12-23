//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// A fixture row can exercise dispatch but cannot edit release bytes or claim
// a live run. Every adapter has to stay dark while its owner gate is open.
func TestAttachedDeliveryManifest(t *testing.T) {
	m, err := parseAttachedPaths(attachedRelease)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, row := range m.Paths {
		seen[row.Binary] = true
		if row.State != "open" || m.enabled(row.Binary, row.Version, row.Path) {
			t.Fatal("delivery enabled without the owner's live conformance receipt", row.Peer)
		}
	}
	if len(seen) != 6 {
		t.Fatal("missing release pin", seen)
	}
	if !slices.Equal(m.Launch, []string{"claude", "codex", "grok", "agy"}) {
		t.Fatal("the release offers other harnesses than its four", m.Launch)
	}
	refuse := func(change func(*attachedPathManifest)) {
		t.Helper()
		bad, err := parseAttachedPaths(attachedRelease)
		if err != nil {
			t.Fatal(err)
		}
		change(bad)
		data, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseAttachedPaths(data); err == nil {
			t.Fatalf("accepted malformed manifest %s", data)
		}
	}
	refuse(func(m *attachedPathManifest) { m.Paths[0].State = "pass" })
	refuse(func(m *attachedPathManifest) { m.Paths[0].State = "enabled" })
	refuse(func(m *attachedPathManifest) { m.Paths[0].Commit = strings.Repeat("a", 40) })
	refuse(func(m *attachedPathManifest) { m.Paths[0].Peer = m.Paths[1].Peer })
	refuse(func(m *attachedPathManifest) { m.Paths[0].Path = "undocumented" })
	refuse(func(m *attachedPathManifest) { m.Paths[0].Version = "latest" })
	refuse(func(m *attachedPathManifest) { m.Paths = append(m.Paths, m.Paths[0]) })
	refuse(func(m *attachedPathManifest) { m.Paths = m.Paths[1:] })
	refuse(func(m *attachedPathManifest) { m.Launch = nil })
	refuse(func(m *attachedPathManifest) { m.Launch = append(m.Launch, m.Launch[0]) })
	refuse(func(m *attachedPathManifest) { m.Launch = append(m.Launch, "cursor") })
	if _, err := parseAttachedPaths([]byte(`{"v":1,"v":1,"paths":[]}`)); err == nil {
		t.Fatal("ambiguous release")
	}
	for _, row := range m.Paths {
		row.State = "pass"
		row.Commit = strings.Repeat("a", 40)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	m, err = parseAttachedPaths(data)
	if err != nil {
		t.Fatal(err)
	}
	// a live pass opens a launch harness alone, and the later two only once a
	// release names them
	for _, row := range m.Paths {
		if m.enabled(row.Binary, row.Version, row.Path) != slices.Contains(m.Launch, row.Binary) {
			t.Fatal("exact passing fixture was refused, or a later harness opened", row.Peer)
		}
	}
	m.Launch = append(m.Launch, "gemini", "copilot")
	for _, row := range m.Paths {
		if !m.enabled(row.Binary, row.Version, row.Path) {
			t.Fatal("a release that names a later harness kept it closed", row.Peer)
		}
	}
	// a new session is never a way into an open one, and no other version
	// inherits a pinned release's
	if m.selectPath("claude", "2.1.334", []string{AttachedNewSessionPath}) != "" || m.enabled("claude", "2.1.335", AttachedNewSessionPath) ||
		m.enabled("copilot", "1.0.118", AttachedNewSessionPath) || m.enabled("grok", "1.0.97", AttachedNewSessionPath) {
		t.Fatal("a new session's path was taken for another")
	}
	paths := attachedPaths("codex")
	if m.selectPath("codex", "0.172.0", paths) != "app-server" || m.selectPath("codex", "0.172.1", paths) != "queue" ||
		m.selectPath("claude", "2.1.335", attachedPaths("claude")) != "hook" || m.selectPath("grok", "2.0.0", attachedPaths("grok")) != "" ||
		m.selectPath("gemini", "0.71.1", nil) != "" {
		t.Fatal("wrong path or experimental inheritance")
	}
	for _, row := range m.Paths {
		if row.Binary == "codex" && row.Path != "hook" {
			row.State = "fail"
		}
	}
	if m.selectPath("codex", "0.172.0", paths) != "hook" || m.selectPath("codex", "0.172.1", paths) != "hook" {
		t.Fatal("failed path promoted")
	}
}
