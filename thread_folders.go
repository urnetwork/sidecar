//go:build !ios_extension && !sidecar_http

// The directories a person registered are device-local settings. They never appear in the
// record or in a network request. Use the Harness's authenticated, sealed local directory.
package sidecar

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
)

const threadFoldersFile = "thread-folders.json"

// Only the on-device host supplies persistent settings.
type threadFoldersLocal interface {
	threadFoldersStore() (SidecarStore, error)
}

// The same protected directory that holds the device's open runs.
func (self *harnessSidecarThreads) threadFoldersStore() (SidecarStore, error) {
	return self.sidecar.LocalStore().Directory(harnessComponentName, harnessComponentName)
}

// Restore only after the complete sealed file authenticated. Each folder will be revalidated before use.
func (self *ThreadMonitor) loadFolders() error {
	if self.local == nil || self.loaded {
		return nil
	}
	store, err := self.local.threadFoldersStore()
	if err != nil {
		return err
	}
	reader, err := store.Open(threadFoldersFile)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		self.loaded = true
		return nil
	}
	if err != nil {
		return err
	}
	defer reader.Close()
	raw, err := io.ReadAll(reader)
	if err != nil {
		return err
	}
	var folders []string
	if err := json.Unmarshal(raw, &folders); err != nil {
		return err
	}
	for _, folder := range folders {
		self.folders[folder] = map[string]threadFolderFinding{}
		self.fileFolder(folder, true)
	}
	if len(folders) > 0 {
		self.nextFolder = self.clock.Now()
	}
	self.loaded = true
	return nil
}

// Commit the new set before reporting success, including the empty set after the final removal.
func (self *ThreadMonitor) saveFolders() error {
	if self.local == nil {
		return nil
	}
	store, err := self.local.threadFoldersStore()
	if err != nil {
		return err
	}
	writer, err := store.Create(threadFoldersFile)
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := json.NewEncoder(writer).Encode(slices.Sorted(maps.Keys(self.folders))); err != nil {
		return err
	}
	return writer.Commit()
}
