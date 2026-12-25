//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A verified desktop watch controls the summary offered to an attached
// harness at its next prompt.
package sidecar

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Only a currently watched file of this enrollment can be offered. The
// relative path is escaped into one token and no bytes enter the result.
func TestFileEditorPromptSave(t *testing.T) {
	core, workspace, _ := testFileEditorHost(t)
	folder := workspace.HostPath()
	if runtime.GOOS != "windows" {
		alias := filepath.Join(t.TempDir(), "via")
		if err := os.Symlink(filepath.Dir(folder), alias); err != nil {
			t.Fatal(err)
		}
		folder = filepath.Join(alias, filepath.Base(folder))
	}
	canonical, anchor, err := fileFolderDirectory(folder)
	if err != nil {
		t.Fatal(err)
	}
	index := &fileFolder{root: filepath.ToSlash(canonical), anchor: anchor, deviceId: core.Identity().SidecarId, names: &workspace.names, ready: true}
	if _, err := core.folderSet().register(filepath.ToSlash(folder), index); err != nil {
		t.Fatal(err)
	}
	row := workspace.names.snapshot().paths["notes.md"]
	id := row.file.FileId
	key := fileIdentity{id: id, scope: fileScope{where: 3, deviceId: index.deviceId}}
	seen := map[Id]uint64{id: core.FilePromptSequence()}
	core.noteFilePromptSave(key, "notes.md", 0, []byte("one"), []byte("two"))
	core.noteFilePromptSave(key, "notes.md", 0, []byte("two"), []byte("three"))
	saves := core.FilePromptSaves(folder, seen)
	if len(saves) != 1 || saves[0].Sequence != core.FilePromptSequence() || saves[0].Added != 1 || saves[0].Removed != 1 {
		t.Fatalf("summary %v", saves)
	}
	if len(core.FilePromptSaves(canonical, seen)) != 1 {
		t.Fatal("the canonical watch and its alias disagree")
	}
	seen[id] = saves[0].Sequence
	if len(core.FilePromptSaves(folder, seen)) != 0 {
		t.Fatal("repeated summary")
	}
	index.status(false, "rescan")
	if len(core.FilePromptSaves(folder, map[Id]uint64{id: 0})) != 0 {
		t.Fatal("stale folder")
	}
	saves[0].Path = "notes/look \"now\".md"
	if !strings.Contains(saves[0].Line(), "notes/look%20%22now%22.md") {
		t.Fatal("unsafe path")
	}
	if line := saves[0].Line(); strings.Contains(line, "version") {
		t.Fatalf("a file on a disk was told of with a version: %s", line)
	}
	saves[0].Version = 4
	if line := saves[0].Line(); !strings.Contains(line, " (version 4): +1 −1 lines.") {
		t.Fatalf("a repo file was told of without its version: %s", line)
	}
}

// A save of a mounted folder's file is told of once the folder is scanned again: a scan that did not reach it, as while
// its disk is out, takes nothing from what the agent may read.
func TestFileSaveToldOnceItsFolderIsScannedAgain(t *testing.T) {
	agent, workspace, told := testFileNoticedAgent(t)
	canonical, anchor, err := fileFolderDirectory(workspace.HostPath())
	if err != nil {
		t.Fatal(err)
	}
	agent.stateLock.Lock()
	var notice *fileAgentNotice
	for _, held := range agent.fileNotices {
		notice = held
	}
	agent.stateLock.Unlock()
	core := notice.owner
	index := &fileFolder{root: filepath.ToSlash(canonical), anchor: anchor, deviceId: core.Identity().SidecarId, names: &workspace.names, ready: true}
	if _, err := core.folderSet().register(index.root, index); err != nil {
		t.Fatal(err)
	}
	notice.path = index.root + "/notes.md"
	for _, step := range []struct {
		ready bool
		want  int
	}{{ready: false, want: 0}, {ready: true, want: 1}, {ready: true, want: 1}} {
		index.status(step.ready, "")
		if err := agent.deliverFileNotices(t.Context()); err != nil {
			t.Fatal(err)
		}
		if count := told(); count != step.want {
			t.Fatalf("with the folder scanned %t the agent was told of the save %d times, want %d", step.ready, count, step.want)
		}
	}
}
