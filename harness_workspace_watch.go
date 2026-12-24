//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Another program's files in a local agent's workspace (DESIGN-COMPUTE §39.5's covers row, §39.6's events row). The
// Harness's own writes publish their names before they return. What a person's editor, a build or any other program puts
// there reaches the names index by the host's file events, as an attached session's folder does, so that a find shows it
// within 2 s. A host that installed no watch, a phone's app for one, keeps its workspace to itself.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// The workspace just made, its folder watched for as long as it stands. The watch starts before anybody is told of the
// workspace, so nothing put there is missed.
func (self *Harness) watchedWorkspace(workspace *harnessWorkspace, err error) (*harnessWorkspace, error) {
	if err != nil {
		return nil, err
	}
	if network, ok := self.network.(*harnessSidecarNetwork); ok && network != nil && network.sidecar != nil {
		watch, native := network.sidecar.folderWatches()
		store, _ := network.sidecar.LocalStore().Directory("file-names", "search")
		workspace.followFiles(watch, native, store)
	}
	return workspace, nil
}

// What the host watches a folder with, nil for what it has none of.
func (self *Sidecar) folderWatches() (func(string, func(string)) (func(), error), FileFolderEventSource) {
	editors := self.editors()
	editors.stateLock.Lock()
	defer editors.stateLock.Unlock()
	return editors.watchFolder, editors.nativeFolder
}

// Rescans what changed in the workspace after each batch of events, and the whole of it every FolderRescanInterval,
// which alone finds a change where the host can watch no more folders. Until closeWorkspace. A workspace is made anew
// for each run, so no event cursor outlives it: store is only what the host's own source reads one from.
func (self *harnessWorkspace) followFiles(watch func(string, func(string)) (func(), error), native FileFolderEventSource, store SidecarStore) {
	if self.container != nil || watch == nil && native == nil {
		return
	}
	folder, err := filepath.EvalSymlinks(self.hostPath)
	if err != nil {
		return
	}
	settings := DefaultFileFindSettings()
	batch := &fileFolderBatch{pending: make(chan struct{}, 1)}
	changed := func(name string) {
		if name == "" || self.changedOutside(name) {
			batch.changed(name)
		}
	}
	var stop func()
	if native != nil && store != nil {
		key := sha256.Sum256([]byte(folder))
		stop, _, _ = native(store, hex.EncodeToString(key[:]), folder, settings, changed)
	}
	if stop == nil && watch != nil {
		stop, _ = watch(folder, changed)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	self.endWatch = func() {
		cancel()
		<-done
	}
	clock := clockOrReal(self.clock)
	go func() {
		defer close(done)
		if stop != nil {
			defer stop()
		}
		var repair <-chan time.Time
		for {
			if repair == nil {
				repair = clock.After(settings.FolderRescanInterval)
			}
			dir := "."
			select {
			case <-ctx.Done():
				return
			case <-repair:
				repair = nil
			case <-batch.pending:
				select {
				case <-ctx.Done():
					return
				case <-clock.After(settings.FolderRefreshDelay):
				}
				dir = batch.take()
			}
			// a file gone as the scan met it, or a folder gone whole, leaves the wider scan to say what stands; one that
			// fails too waits for the event of what it met, or for the next repair
			if err := self.rescanNames(dir); err != nil && dir != "." && ctx.Err() == nil {
				_ = self.rescanNames(".")
			}
		}
	}()
}

// Whether the file at name is not as the index has it: a change the Harness did not make, or has not published yet. What
// git keeps in its own folder is no name of the index's, and a new repository's folder changes the ignore rules.
func (self *harnessWorkspace) changedOutside(name string) bool {
	if !indexNameAllowed(name) {
		return strings.EqualFold(path.Base(name), ".git")
	}
	row := self.names.row(name)
	info, err := self.root.Lstat(harnessWorkspaceHostName(name))
	if err != nil {
		return row != nil
	}
	return !row.unchanged(info)
}
