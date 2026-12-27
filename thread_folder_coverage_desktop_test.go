//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Exercise the real workspace scan, folder registration and read checks on a disposable root.
func TestThreadFolderCoverageSnapshot(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "registered")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	core, _ := newTestRemoteHarnessRoster(t)
	holder := core.Identity().SidecarId
	host := &harnessSidecarThreads{sidecar: core, clock: core.settings.ClockOrReal()}
	register := func() *fileFolder {
		canonical, anchor, err := fileFolderAnchor(path, home)
		if err != nil {
			t.Fatal(err)
		}
		index := &fileFolder{root: canonical, anchor: anchor, deviceId: holder, names: &workspaceNames{deviceId: holder}, indexing: true, cancel: func() {}}
		if previous, err := core.folderSet().register(canonical, index); err != nil || previous != nil {
			t.Fatal("unexpected prior watch", err)
		}
		return index
	}
	index := register()
	scan := func() {
		root, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		workspace := &harnessWorkspace{root: root}
		workspace.names.deviceId = holder
		if err := workspace.rescanNames("."); err != nil {
			t.Fatal(err)
		}
		next := workspace.names.snapshot()
		index.names.publishScan(index.names.snapshot(), next.paths, next.ignores, next.gitRoots, func(string) bool { return true })
		index.status(true, "")
	}
	check := func(state, warning string, files, repos int) {
		t.Helper()
		rows, err := threadFolderSnapshots(t.Context(), []string{path}, host, holder)
		if err != nil || len(rows) != 1 {
			t.Fatal("watch", err)
		}
		row := rows[0]
		if row.Path != path || row.State != state || row.Warning != warning {
			t.Fatal("wrong progress", row)
		}
		if state != "ready" {
			if row.Files != nil || row.Repositories != nil {
				t.Fatal("counts unavailable", row)
			}
			return
		}
		if row.Files == nil || row.Repositories == nil || *row.Files != files || *row.Repositories != repos ||
			len(core.FileFolderIds(path)) != files {
			t.Fatal("counts disagree", row)
		}
	}
	check("indexing", "", 0, 0)
	scan()
	check("ready", "", 0, 0)
	if err := os.Mkdir(filepath.Join(path, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(path, "read.md")
	if err := os.WriteFile(file, []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, filepath.Join(path, "alias")); err != nil {
		t.Fatal(err)
	}
	_, current := host.threadFolderStatus(t.Context(), path, holder)
	index.scanning()
	check("indexing", "", 0, 0)
	scan()
	if current == nil || current() {
		t.Fatal("an earlier scan retained its authority")
	}
	check("ready", "", 1, 1)
	index.status(true, "Folder uses periodic rescans")
	check("ready", "periodic", 1, 1)
	index.status(true, "Folder cache unavailable")
	check("ready", "cache", 1, 1)
	index.status(false, "Folder unavailable")
	check("unavailable", "", 0, 0)
	index.status(true, "")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		check("unavailable", "", 0, 0)
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := host.threadFolderStatus(t.Context(), path, NewId()); got.State != "unavailable" {
		t.Fatal("another account read counts")
	}
	_, current = host.threadFolderStatus(t.Context(), path, holder)
	core.UnwatchFileFolder(path)
	check("unavailable", "", 0, 0)
	index = register()
	scan()
	if current == nil || current() {
		t.Fatal("same path re-registration accepted an earlier read")
	}
	_, current = host.threadFolderStatus(t.Context(), path, holder)
	moved := filepath.Join(home, "moved")
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, path); err != nil {
		t.Fatal(err)
	}
	check("unavailable", "", 0, 0)
	if current == nil || current() {
		t.Fatal("alias served the previous root")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	check("unavailable", "", 0, 0)
	core.UnwatchFileFolder(path)
}
