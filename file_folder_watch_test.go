//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Event batches, offline snapshots, stable identities and folder scope.
package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Overflows and unrelated directories widen one coalesced repair to the
// whole root. A second batch starts independently.
func TestFileFindFolderOverflow(t *testing.T) {
	batch := &fileFolderBatch{pending: make(chan struct{}, 1)}
	batch.changed("a/b/one")
	batch.changed("a/c/two")
	if dir := batch.take(); dir != "a" {
		t.Fatalf("common ancestor %q", dir)
	}
	batch.changed("a/c/three")
	batch.changed("")
	if dir := batch.take(); dir != "." {
		t.Fatalf("overflow covered %q", dir)
	}
	batch.changed("a/c/four")
	if dir := batch.take(); dir != "a/c" {
		t.Fatalf("next event covered %q", dir)
	}
}

// A certified directory cannot be the entire home, a parent of it, an
// internal directory, or a link out of the mounted worktree.
func TestFileFindFolderBoundary(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "home")
	work := filepath.Join(home, "work")
	for _, name := range []string{".git", ".jj"} {
		if err := os.MkdirAll(filepath.Join(work, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, denied := range []string{home, parent, filepath.Join(work, ".git"), filepath.Join(work, ".jj"), "relative"} {
		if _, err := fileFolderPath(denied, home); err == nil {
			t.Fatalf("accepted %q", denied)
		}
	}
	if _, err := fileFolderPath(work, home); err != nil {
		t.Fatal(err)
	}
	if link := filepath.Join(work, "outside"); os.Symlink(home, link) == nil {
		if _, err := fileFolderPath(link, home); err == nil {
			t.Fatal("accepted a link")
		}
	}
}

// A jj workspace with no git beside it is indexed as a folder: by its ignore files, its own directory left out
// (DESIGN-THIRD-PASS.md 52.5).
func TestFileFindFolderJjWorkspace(t *testing.T) {
	folder := t.TempDir()
	for name, body := range map[string]string{
		".jj/repo/store/type": "git", ".jj/.gitignore": "/*\n", ".gitignore": "*.log\n", "notes.md": "notes", "build.log": "built",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(folder, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	workspace := &harnessWorkspace{root: root}
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	rows, err := workspace.names.snapshot().candidates(".", DefaultFileFindSettings())
	if err != nil {
		t.Fatal(err)
	}
	ignored := map[string]bool{}
	for _, row := range rows {
		ignored[row.file.Path] = row.file.Ignored
	}
	if len(ignored) != 3 || ignored["notes.md"] || !ignored["build.log"] || ignored[".gitignore"] {
		t.Fatalf("indexed %v", ignored)
	}
	batch := &fileFolderBatch{pending: make(chan struct{}, 1)}
	batch.changed(".jj/repo/op_heads/heads/lock")
	if dir := batch.take(); dir != "." {
		t.Fatalf("jj's own files changed under %q", dir)
	}
}

// A post-restart repair keeps an identity only after verifying the
// current inode and metadata. An old path reused by a new file remains
// distinct and a second enrollment never sees either path.
func TestFileFindFolderRestart(t *testing.T) {
	folder := t.TempDir()
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("old.md", "notes")
	workspace := &harnessWorkspace{root: root}
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	before := workspace.names.snapshot().paths["old.md"]
	hint := folderHint(root, before)
	if err := os.Rename(filepath.Join(folder, "old.md"), filepath.Join(folder, "moved.md")); err != nil {
		t.Fatal(err)
	}
	write("old.md", "other file")
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	now := workspace.names.snapshot()
	if now.paths["moved.md"].file.FileId != before.file.FileId || now.paths["old.md"].file.FileId == before.file.FileId {
		t.Fatal("move lost an id or a replacement inherited it")
	}
	if hint != nil {
		after := &harnessWorkspace{root: root}
		if err := after.rescanNames("."); err != nil {
			t.Fatal(err)
		}
		current := after.names.snapshot()
		restoreFolderIds(root, current, []*fileFolderHint{hint})
		if current.paths["moved.md"].file.FileId != before.file.FileId || current.paths["old.md"].file.FileId == before.file.FileId {
			t.Fatal("restart lost an id or a replacement inherited it")
		}
	}
	device := NewId()
	sc := &Sidecar{identity: &SidecarIdentity{SidecarId: device}}
	index := &fileFolder{root: filepath.ToSlash(folder), deviceId: device, names: &workspace.names, ready: true}
	sc.folderSet().folders[index.root] = index
	if err := os.Remove(filepath.Join(folder, "moved.md")); err != nil {
		t.Fatal(err)
	}
	rows, _, err := sc.folderCandidates(context.Background(), FileFindArgs{Path: index.root})
	if err != nil || len(rows) != 2 || rows[0].scope.where != 3 {
		t.Fatalf("held snapshot looked at the tree: %d %v", len(rows), err)
	}
	sc.identity.SidecarId = NewId()
	rows, _, err = sc.folderCandidates(context.Background(), FileFindArgs{Everywhere: true})
	if err != nil || len(rows) != 0 {
		t.Fatalf("other enrollment: %d %v", len(rows), err)
	}
}

// A second registration by an alias shares the canonical watch. Moving
// its parent may revoke a lookup but must never move or redirect removal.
func TestFileFindFolderParentAlias(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	core, _ := newTestRemoteHarnessRoster(t)
	if core.ctx == nil {
		core.ctx = t.Context()
	}
	if core.Identity() == nil {
		t.Fatal("missing fixture identity")
	}
	registry := core.folderSet()
	// Seed the two ready watches just as an earlier session's scan did.
	seed := func(parent string) (string, context.Context, Id) {
		t.Helper()
		work := filepath.Join(home, parent, "work")
		if err := os.MkdirAll(work, 0700); err != nil {
			t.Fatal(err)
		}
		root, err := fileFolderPath(work, home)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		device := core.Identity().SidecarId
		held := &fileFolder{root: root, cancel: cancel, deviceId: device, ready: true, names: &workspaceNames{deviceId: device}}
		held.names.publishFile("notes.md", []byte(parent), core.clock.Now(), nil)
		registry.folders[root] = held
		return work, ctx, held.names.snapshot().paths["notes.md"].file.FileId
	}
	first, one, id := seed("first")
	second, two, other := seed("second")
	link := filepath.Join(home, "via")
	if err := os.Symlink(filepath.Dir(first), link); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(link, "work")
	if err := core.WatchFilePaths(alias, home, nil); err != nil {
		t.Fatal(err)
	}
	if core.FileFolderIds(alias)["notes.md"] != id {
		t.Error("registered spelling lost its file id")
	}
	if core.FileFolderIds(first)["notes.md"] != id {
		t.Fatal("canonical spelling lost its file id")
	}
	if err := os.Symlink(filepath.Dir(second), link+"-new"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(link+"-new", link); err != nil {
		t.Fatal(err)
	}
	if core.FileFolderIds(alias) != nil {
		t.Error("changed parent redirected the query")
	}
	if err := core.WatchFilePaths(alias, home, nil); err == nil {
		t.Error("changed parent redirected the registration")
	}
	core.UnwatchFileFolder(alias)
	if one.Err() == nil || core.FileFolderIds(first) != nil {
		t.Error("original watch survived removal by its registered spelling")
	}
	if two.Err() != nil || core.FileFolderIds(second)["notes.md"] != other {
		t.Error("removal followed a changed parent")
	}
	core.UnwatchFileFolder(alias)
	if two.Err() != nil {
		t.Error("repeated removal followed a changed parent")
	}
}

// Replacing a directory in place preserves its spelling, not its watch.
func TestFileFindFolderReplacement(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(home, "project")
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	name, anchor, err := fileFolderAnchor(work, home)
	if err != nil {
		t.Fatal(err)
	}
	core, _ := newTestRemoteHarnessRoster(t)
	held := &fileFolder{root: name, anchor: anchor, deviceId: core.Identity().SidecarId, names: &workspaceNames{}, ready: true}
	registry := core.folderSet()
	if _, err := registry.register(name, held); err != nil {
		t.Fatal(err)
	}
	if core.FileFolderIds(work) == nil {
		t.Fatal("active directory missing")
	}
	if err := os.Rename(work, work+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	if core.FileFolderIds(work) != nil {
		t.Fatal("new directory inherited the old identity")
	}
	_, replacement, err := fileFolderAnchor(work, home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.register(name, &fileFolder{root: name, anchor: replacement, deviceId: held.deviceId}); err == nil {
		t.Fatal("new directory redirected active watch")
	}
}

// Simulate a parent retargeted between MCP's check and the very first
// watch. Neither a matching name alone nor a matching inode is enough.
func TestFileFindFolderAdmissionPin(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first, second := filepath.Join(home, "first", "work"), filepath.Join(home, "second", "work")
	for _, work := range []string{first, second} {
		if err := os.MkdirAll(work, 0700); err != nil {
			t.Fatal(err)
		}
	}
	via := filepath.Join(home, "via")
	if err := os.Symlink(filepath.Dir(first), via); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(via, "work")
	expected, err := os.Lstat(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(second), via+"-new"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(via+"-new", via); err != nil {
		t.Fatal(err)
	}
	current, err := os.Lstat(source)
	if err != nil {
		t.Fatal(err)
	}
	core, _ := newTestRemoteHarnessRoster(t)
	if core.ctx == nil {
		core.ctx = t.Context()
	}
	registry := core.folderSet()
	root := filepath.ToSlash(second)
	registry.folders[root] = &fileFolder{deviceId: core.Identity().SidecarId, root: root, anchor: current}
	for _, refused := range []struct {
		path string
		info os.FileInfo
	}{
		{path: first, info: expected},
		{path: first, info: current},
		{path: second, info: expected},
		{path: second},
	} {
		if err := core.WatchCheckedFilePaths(source, home, refused.path, refused.info, nil); err == nil || registry.registered(source) != nil {
			t.Fatal("unverified directory acquired a watch")
		}
	}
	if err := core.WatchCheckedFilePaths(source, home, second, current, nil); err != nil || registry.registered(source) != registry.folders[root] {
		t.Fatalf("verified spelling did not share the existing watch: %v", err)
	}
}

// The regular file is eligible while this device's watch is current.
// A directory or a symbolic link never supplies a file identity.
func TestFileFindFolderIdsOnlyFiles(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(filepath.Join(work, "docs"), 0700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(work, "docs", "read.md")
	if err := os.WriteFile(name, []byte("note"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(name, filepath.Join(work, "link.md")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(work)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	workspace := &harnessWorkspace{root: root}
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	core, _ := newTestRemoteHarnessRoster(t)
	canonical, anchor, err := fileFolderAnchor(work, home)
	if err != nil {
		t.Fatal(err)
	}
	held := &fileFolder{root: canonical, anchor: anchor, deviceId: core.Identity().SidecarId, names: &workspace.names, ready: true}
	if _, err := core.folderSet().register(canonical, held); err != nil {
		t.Fatal(err)
	}
	got := core.FileFolderIds(work)
	if len(got) != 1 || got["docs/read.md"] == (Id{}) {
		t.Fatalf("verified files %v", got)
	}
	held.status(false, "lost coverage")
	if core.FileFolderIds(work) != nil {
		t.Fatal("lost coverage supplied file identities")
	}
	held.status(true, "")
	held.deviceId = NewId()
	if core.FileFolderIds(work) != nil {
		t.Fatal("switched device supplied file identities")
	}
}
