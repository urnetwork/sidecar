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
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
// which alone finds a change where the host can watch no more folders. Until closeWorkspace. A workspace is made for
// one run, whose names are all read again when it is taken up after a restart, so no event cursor has to outlive this
// process: store is only what the host's own source reads one from.
func (self *harnessWorkspace) followFiles(watch func(string, func(string)) (func(), error), native FileFolderEventSource, store SidecarStore) {
	if self.container != nil || watch == nil && native == nil {
		return
	}
	folder, err := filepath.EvalSymlinks(self.hostPath)
	if err != nil {
		return
	}
	settings := DefaultFileFindSettings()
	events := &harnessWorkspaceEvents{limit: settings.ChangedNameCount, pending: make(chan struct{}, 1)}
	var stop func()
	if native != nil && store != nil {
		key := sha256.Sum256([]byte(folder))
		stop, _, _ = native(store, hex.EncodeToString(key[:]), folder, settings, events.changed)
	}
	if stop == nil && watch != nil {
		stop, _ = watch(folder, events.changed)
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
			case <-events.pending:
				select {
				case <-ctx.Done():
					return
				case <-clock.After(settings.FolderRefreshDelay):
				}
				if dir = self.changedOutside(events.take()); dir == "" {
					continue
				}
			}
			// a file gone as the scan met it, or a folder gone whole, leaves the wider scan to say what stands; one that
			// fails too waits for the event of what it met, or for the next repair
			if err := self.rescanNames(dir); err != nil && dir != "." && ctx.Err() == nil {
				_ = self.rescanNames(".")
			}
		}
	}()
}

// The names the host reported since the last scan: all of them where it dropped some, or named more than limit.
type harnessWorkspaceEvents struct {
	limit   int
	pending chan struct{}

	stateLock sync.Mutex
	names     map[string]bool
	all       bool
}

// One event of the host's, by the name relative to the workspace, empty where it dropped some. What git keeps in its own
// folder is no name of the index's, and a new repository's folder changes the ignore rules.
func (self *harnessWorkspaceEvents) changed(name string) {
	if name != "" && !indexNameAllowed(name) && !strings.EqualFold(path.Base(name), ".git") {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.names == nil {
		self.names = map[string]bool{}
	}
	self.names[name] = true
	if name == "" || self.limit < len(self.names) {
		self.all, self.names = true, nil
	}
	select {
	case self.pending <- struct{}{}:
	default:
	}
}

// What was reported, and whether that is only part of what changed. A report from here on is the next scan's.
func (self *harnessWorkspaceEvents) take() (names []string, all bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names, all = slices.Collect(maps.Keys(self.names)), self.all
	self.names, self.all = nil, false
	select {
	case <-self.pending:
	default:
	}
	return names, all
}

// The folder that holds every name that is not as the index has it, empty where each is: the Harness's own writes were
// published by the time their events are looked at, and need no scan.
func (self *harnessWorkspace) changedOutside(names []string, all bool) string {
	if all {
		return "."
	}
	batch := &fileFolderBatch{pending: make(chan struct{}, 1)}
	for _, name := range names {
		row := self.names.row(name)
		info, err := self.root.Lstat(harnessWorkspaceHostName(name))
		if err != nil && row == nil || err == nil && row.unchanged(info) {
			continue
		}
		batch.changed(name)
	}
	if batch.directory == "" {
		return ""
	}
	return batch.take()
}
