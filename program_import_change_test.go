//go:build !ios_extension && !sidecar_http && !js

// The old and candidate public trees and all side effects stay in memory.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

// A local snapshot, a read-only public host and one reserved program.
type importUpdateFixture struct {
	*importRunnerFixture
	old     []byte
	commits []ProgramImportCommit
	moved   bool
}

// The exact member's installed source is the only acceptable base.
func (self *importUpdateFixture) InstalledSource(ctx context.Context, enclave string, snapshot string, limit int64) ([]byte, error) {
	ref := self.saved[0].Reference
	if ref.Enclave != enclave || ref.Snapshot != snapshot || int64(len(self.old)) > limit {
		return nil, ErrProgramImportChanged
	}
	return bytes.Clone(self.old), nil
}

// The personal host can fetch a diff only between these two hashes.
func (self *importUpdateFixture) ImportCommits(ctx context.Context, source, previous, next string) ([]ProgramImportCommit, error) {
	if source != "https://github.com/fixtures/folding" || previous != strings.Repeat("a", 40) || next != strings.Repeat("b", 40) {
		return nil, ErrProgramImportChanged
	}
	return slices.Clone(self.commits), nil
}

// The host holds the old pin unchanged until the fresh incarnation is ready.
func (self *importUpdateFixture) ReplaceImport(ctx context.Context, previous *ProgramImportReference, install func() (*ProgramImportProgress, error)) error {
	base := self.saved[0].Reference
	if self.moved || !proto.Equal(base.detail(), previous.detail()) || base.Snapshot != previous.Snapshot || base.Enclave != previous.Enclave {
		return ErrProgramImportChanged
	}
	state, err := install()
	if err != nil {
		return err
	}
	if state.Phase != "ready" || state.Reference.Enclave == previous.Enclave || state.Reference.Fields.UpdateOf != previous.Fields.Commit {
		return ErrProgramImportChanged
	}
	self.saved[0] = state
	return nil
}

// The setup and hook used to be on. Both change and must arrive off.
func testImportUpdate(t *testing.T) (*ProgramSettings, *importUpdateFixture, string) {
	t.Helper()
	host := &importUpdateFixture{importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)}}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	review, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{
		Harness: "codex", SetupHosts: []string{"registry.example"}, Items: map[string]bool{"setup": true, "plugin/hooks/hooks.json": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := review.Reference
	ref.Fields.Commit = strings.Repeat("a", 40)
	ref.Enclave = Id{9}.String()
	ref.Snapshot = strings.Repeat("a", 64)
	host.saved = []*ProgramImportProgress{{Phase: "ready", Reference: ref}}
	host.old = testImportArchive(t, host.files, "")
	host.commits = []ProgramImportCommit{{Commit: strings.Repeat("b", 40), Author: "A developer", Date: "2026-12-18", Message: "Add another fold"}}
	host.files["LICENSE"] = importFile{data: []byte("SPDX-License-Identifier: Apache-2.0\n")}
	host.files["setup"] = importFile{executable: true, data: []byte("new fixture setup")}
	host.files["plugin/hooks/hooks.json"] = importFile{data: []byte(`{"hooks":{"post":[]}}`)}
	host.files["plugin/.mcp.json"] = importFile{data: []byte(`{"mcpServers":{"paper":{"command":"fixture"},"ink":{"command":"new"}}}`)}
	host.files["readme.md"] = importFile{data: []byte("Compare only.")}
	return settings, host, ref.Name
}

// Review and a licence choice precede one sealed kind 19. No ordinary Get
// can install a replacement, even with a well-formed reviewed reference.
func TestProgramImportUpdate(t *testing.T) {
	ctx := t.Context()
	settings, host, name := testImportUpdate(t)
	change, err := settings.ReviewPackUpdate(ctx, name, nil)
	if err != nil {
		t.Fatal(err)
	}
	after := change.After.Reference
	if len(change.Files) != 5 || change.Files[3].Area != "file" || len(change.Commits) != 1 ||
		!change.NeedsLicenceReview || len(change.Licences) == 0 || change.Licences[0].Before != "MIT" || change.Licences[0].After != "Apache-2.0" ||
		after.Fields.UpdateOf != strings.Repeat("a", 40) || after.Fields.Commit != strings.Repeat("b", 40) {
		t.Fatalf("incomplete review %+v", change)
	}
	for _, path := range []string{"setup", "plugin/hooks/hooks.json", "plugin/.mcp.json:ink"} {
		if !slices.Contains(after.Fields.Off, path) {
			t.Fatalf("not off %s", path)
		}
	}
	keep := []string{"plugin/hooks/hooks.json"}
	kept, err := settings.ReviewPackUpdate(ctx, name, keep)
	if err != nil || !slices.Contains(kept.After.Reference.Fields.On, keep[0]) || kept.Digest == change.Digest {
		t.Fatalf("hook review %v", err)
	}
	if _, err := settings.GetProgramImport(ctx, host, host, after); err == nil {
		t.Fatal("update substituted for Get")
	}
	if _, err := settings.UpdatePack(ctx, name, nil, change.Digest, true, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatal(err)
	}
	if _, err := settings.UpdatePack(ctx, name, nil, change.Digest, false, true); !errors.Is(err, ErrProgramImportLicence) {
		t.Fatal(err)
	}
	if _, err := settings.UpdatePack(ctx, name, keep, change.Digest, true, true); err == nil || len(host.broker) != 0 || len(host.steps) != 0 {
		t.Fatal("unreviewed choices reached the runner")
	}
	state, err := settings.UpdatePack(ctx, name, nil, change.Digest, true, true)
	if err != nil || state != host.saved[0] || state.Reference.Fields.Commit != after.Fields.Commit || host.script != "" ||
		len(host.broker) != 1 || !slices.Equal(host.steps, []string{"setup", "install", "snapshot"}) {
		t.Fatalf("bad replacement %v %v", err, host.steps)
	}
	if _, err := settings.UpdatePack(ctx, name, nil, change.Digest, true, true); err == nil || len(host.broker) != 1 {
		t.Fatal("replayed update")
	}
}

// The review stops on the changed licence in words, and names a host only the new setup's text mentions. That host opens
// by its own Keep on a setup the person keeps on, and stays open while a later commit leaves the setup as it was.
func TestProgramImportUpdateHosts(t *testing.T) {
	const added = "packages.example"
	settings, host, name := testImportUpdate(t)
	host.files["setup"] = importFile{executable: true, data: []byte("npm fixture setup\ncurl -fsS https://" + added + "/reader.tgz\ncurl \"https://$MIRROR/x\" https://127.0.0.1/y\n")}
	row := func(keep ...string) (*ProgramImportUpdate, *ProgramImportHostChange) {
		t.Helper()
		change, err := settings.ReviewPackUpdate(t.Context(), name, keep)
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(change.Hosts, func(entry ProgramImportHostChange) bool { return entry.Host == added })
		if index < 0 || slices.ContainsFunc(change.Hosts, func(entry ProgramImportHostChange) bool { return entry.Host == "127.0.0.1" }) {
			t.Fatalf("setup hosts %+v", change.Hosts)
		}
		return change, &change.Hosts[index]
	}
	change, closed := row()
	if change.Stop != "The licence changed: MIT to Apache-2.0." || !closed.Added || closed.Allowed ||
		slices.Contains(change.After.Reference.Fields.SetupHosts, added) {
		t.Fatalf("stop %q, host %+v", change.Stop, closed)
	}
	if _, closed := row("setup"); closed.Allowed {
		t.Fatal("keeping the setup opened a host the person didn't keep")
	}
	kept, open := row("setup", "host:"+added)
	fields := kept.After.Reference.Fields
	if !open.Added || !open.Allowed || !slices.Contains(fields.SetupHosts, added) || !slices.Contains(fields.SetupHosts, "registry.npmjs.org") ||
		kept.Digest == change.Digest {
		t.Fatalf("kept host %+v %v", open, fields.SetupHosts)
	}
	for _, keep := range [][]string{{"host:" + added}, {"setup", "host:elsewhere.example"}, {"setup", "host:"},
		{"setup", "host:" + added, "host:" + added}, {"setup", "host:registry.npmjs.org"}} {
		if _, err := settings.ReviewPackUpdate(t.Context(), name, keep); !errors.Is(err, ErrProgramImportChanged) {
			t.Errorf("accepted %v: %v", keep, err)
		}
	}
	checkout := &importCheckout{tree: host.files, hosts: map[string]string{"github.com": "source"}}
	same, err := checkout.updateOptions(t.Context(), kept.After.Reference, host.files, host, nil)
	if err != nil || !same.Items["setup"] || !slices.Contains(same.SetupHosts, added) {
		t.Fatalf("an unchanged setup lost its host: %v %v", same.SetupHosts, err)
	}
	slow := kept.After.Reference.clone()
	slow.Fields.SetupMinutes = 45
	if same, err := checkout.updateOptions(t.Context(), slow, host.files, host, nil); err != nil || same.SetupMinutes != 45 {
		t.Fatalf("an update gave its setup %d minutes: %v", same.SetupMinutes, err)
	}
	off := kept.After.Reference.clone()
	off.Fields.On = slices.DeleteFunc(off.Fields.On, func(item string) bool { return item == "setup" })
	if closed, err := checkout.updateOptions(t.Context(), off, host.files, host, nil); err != nil || closed.SetupHosts != nil {
		t.Fatalf("a host stayed open for a setup that is off: %v %v", closed.SetupHosts, err)
	}
	folders := []ProgramImportLicenceChange{{Folder: "a", Before: "MIT", After: "other: New"}, {Folder: "b", Before: "MIT", After: "other: New"},
		{Folder: "c", After: "MIT"}, {Folder: "d", Before: "MIT"}}
	if text := importLicenceStop(folders); text != "The licence changed: MIT to other: New. New folder c has the licence MIT. The folder d, licence MIT, is gone." {
		t.Fatal(text)
	}
}

// Neither stale display data nor a failed setup can remove a working pin.
func TestProgramImportUpdateRefusals(t *testing.T) {
	ctx := t.Context()
	for name, alter := range map[string]func(*importUpdateFixture){
		"snapshot": func(h *importUpdateFixture) { h.old = nil },
		"tree":     func(h *importUpdateFixture) { delete(h.files, "readme.md") },
		"commit":   func(h *importUpdateFixture) { h.commits[0].Commit = strings.Repeat("c", 40) },
		"author":   func(h *importUpdateFixture) { h.commits[0].Author = "another" },
		"version":  func(h *importUpdateFixture) { h.moved = true },
		"approval": func(h *importUpdateFixture) { h.substitute = true },
		"runner":   func(h *importUpdateFixture) { h.block = "wrong enclave" },
	} {
		settings, host, key := testImportUpdate(t)
		held := host.saved[0]
		change, err := settings.ReviewPackUpdate(ctx, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		alter(host)
		if _, err := settings.UpdatePack(ctx, key, nil, change.Digest, true, true); err == nil || held != host.saved[0] || len(host.steps) > 0 {
			t.Errorf("accepted %s", name)
		}
	}
	settings, _, key := testImportUpdate(t)
	for _, keep := range [][]string{{"unknown"}, {"setup", "setup"}, {"plugin/.mcp.json:ink"}} {
		if _, err := settings.ReviewPackUpdate(ctx, key, keep); err == nil {
			t.Errorf("accepted %v", keep)
		}
	}
}

// A file tap has no effect. Only a changed path from this exact review opens.
func TestProgramImportUpdateFile(t *testing.T) {
	ctx := t.Context()
	settings, host, name := testImportUpdate(t)
	request := &ProgramPackChange{Input: name}
	review, err := settings.PackChanges(ctx, request)
	if err != nil || review.File != nil {
		t.Fatal("review", err)
	}
	request.Path = "LICENSE"
	if _, err := settings.PackChanges(ctx, request); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("unbound read", err)
	}
	request.Reviewed = review.Digest
	shown, err := settings.PackChanges(ctx, request)
	if err != nil || shown.Digest != review.Digest || shown.File == nil || shown.File.Path != "LICENSE" || shown.File.Before == nil ||
		shown.File.After == nil || !strings.Contains(*shown.File.Before, "MIT") || !strings.Contains(*shown.File.After, "Apache-2.0") {
		t.Fatal("exact licence comparison", err)
	}
	request.Reviewed[0] ^= 1
	if _, err := settings.PackChanges(ctx, request); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("wrong review", err)
	}
	request.Reviewed = review.Digest
	for _, path := range []string{"../LICENSE", "/LICENSE", "not-present"} {
		request.Path = path
		if _, err := settings.PackChanges(ctx, request); !errors.Is(err, ErrProgramImportChanged) {
			t.Fatal("unlisted path", path, err)
		}
	}
	tree := importTree{"binary": {data: []byte{0, 1}}}
	file := &ProgramImportFilePreview{Path: "binary"}
	if err := file.read(importChanges(nil, tree), nil, tree); err != nil || !file.Binary || file.After != nil || len(host.broker) > 0 {
		t.Fatal("binary or effect", err)
	}
}
