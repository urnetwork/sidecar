//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// A directory the person explicitly adds to the device's monitor is
// immediately available to the same watch used by attached sessions.
package sidecar

import "os"

// Desktop hosts install their platform implementation before enrolling.
// On a host without native notification support the repair scan remains.
func (self *Sidecar) SetFileFolderWatch(watch func(string, func(string)) (func(), error), native FileFolderEventSource) {
	editors := self.editors()
	editors.stateLock.Lock()
	editors.watchFolder = watch
	editors.nativeFolder = native
	editors.stateLock.Unlock()
}

// A committed removal drops the local index even if the folder itself has
// disappeared. Initial loads and additions perform the same safety checks.
func (self *harnessSidecarThreads) threadFileFolder(folder string, added bool) {
	if self.sidecar == nil {
		return
	}
	if !added {
		self.sidecar.UnwatchFileFolder(folder)
		return
	}
	homes, err := personHomes()
	if err != nil {
		return
	}
	for _, home := range homes[1:] {
		if _, err := fileFolderPath(folder, home); err != nil {
			return
		}
	}
	editors := self.sidecar.editors()
	editors.stateLock.Lock()
	watch := editors.watchFolder
	editors.stateLock.Unlock()
	_ = self.sidecar.WatchFilePaths(folder, homes[0], watch)
}

// On Windows the volume serial and file index come from the confined
// handle. The name and timestamp alone do not identify the same file.
var fileFolderDiskId func(*os.Root, string, os.FileInfo) (uint64, uint64)

// Compare live, authorized folder ids with the run's per-file cursor.
// Keep only the newest notice for each exact file (QD-2031).
func (self *Sidecar) FilePromptSaves(folder string, seen map[Id]uint64) []FilePromptSave {
	identity := self.Identity()
	if identity == nil || len(seen) == 0 {
		return nil
	}
	ids := self.FileFolderIds(folder)
	if len(ids) == 0 {
		return nil
	}
	active := self.editors()
	active.stateLock.Lock()
	defer active.stateLock.Unlock()
	var saves []FilePromptSave
	for _, save := range active.promptSaves {
		last, known := seen[save.FileId]
		id, current := ids[save.Path]
		if known && current && save.Sequence > last && save.device == identity.SidecarId && id == save.FileId {
			saves = append(saves, save)
		}
	}
	return saves
}
