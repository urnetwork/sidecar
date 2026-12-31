//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The working copies that scripts left behind (script_files_copy.go). A Git repository's copy can hold work that is nowhere
// else, so the monitor of open work looks at it as it looks at a folder of the person's (§36.7): what isn't pushed shows
// among their open threads. A copy that nobody used for ScriptSettings.CopyKeep goes, once nothing in it is only there. An
// export of a repository's history can always be made again, and goes once it is seen that it holds nothing else.
package sidecar

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Has the monitor watch a folder that sidecar made for itself: it isn't one of the person's, so its files aren't among
// those they find by name.
func (self *ThreadMonitor) watchOwnFolder(ctx context.Context, folder string) error {
	path, err := threadMonitorFolder(folder)
	if err != nil {
		return err
	}
	return self.request(ctx, func(ctx context.Context) error {
		if err := self.loadFolders(); err != nil {
			return err
		}
		if _, held := self.folders[path]; held {
			return nil
		}
		self.folders[path] = map[string]threadFolderFinding{}
		if err := self.saveFolders(); err != nil {
			delete(self.folders, path)
			return err
		}
		if self.nextFolder.IsZero() {
			self.nextFolder = self.clock.Now().Add(self.store.Settings().FolderInterval)
		}
		return nil
	})
}

// Watches the copies of a network, and lets go of those that are done with. Whatever fails leaves them as they are: the
// script goes on.
func keepScriptCopies(ctx context.Context, sidecar *Sidecar, networkId Id, settings *ScriptSettings) {
	base := scriptCopiesDirectory(sidecar, networkId, "")
	if base == "" {
		return
	}
	if harness, err := sidecar.Harness(); err == nil && harness != nil {
		if monitor, err := harness.ThreadMonitor(); err == nil {
			if err := monitor.watchOwnFolder(ctx, base); err != nil {
				sidecar.log.Warningf("[script]the working copies of scripts aren't watched: %s", err)
			}
		}
	}
	pruneScriptCopies(ctx, base, sidecar.clock.Now().Add(-settings.CopyKeep), func(directory string) bool {
		since := int64(0)
		found, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: directory, AloneSince: &since})
		return err == nil && len(found.Findings) == 0 && found.AloneCount == 0
	})
}

// Removes each copy below base, <caller>/<repo>, that was last used before then: an export that holds nothing else, and a
// clone where isDone says that nothing in it is only there.
func pruneScriptCopies(ctx context.Context, base string, before time.Time, isDone func(directory string) bool) {
	copies, err := filepath.Glob(filepath.Join(base, "*", "*"))
	if err != nil {
		return
	}
	for _, directory := range copies {
		if ctx.Err() != nil {
			return
		}
		if info, err := os.Lstat(directory); err != nil || !info.IsDir() || !scriptCopyUsed(directory).Before(before) {
			continue
		}
		if isScriptCopyLeft(directory) {
			_ = os.RemoveAll(directory)
		} else {
			removeOldScriptCopy(directory, func(directory string) bool { return isScriptExportAlone(ctx, directory) || isDone(directory) })
		}
		// the caller's folder too, once it is empty
		_ = os.Remove(filepath.Dir(directory))
	}
}

// Removes a copy where mayGo says so, and no call has its folder now.
func removeOldScriptCopy(directory string, mayGo func(directory string) bool) {
	release, _ := scriptCopyPlaces.try(strings.TrimSuffix(directory, scriptCopyAwaySuffix))
	if release == nil {
		return
	}
	defer release()
	if mayGo(directory) {
		_ = removeScriptCopy(directory, mayGo)
	}
}

// When a copy last changed: its folder, and what git writes as it works there.
func scriptCopyUsed(directory string) time.Time {
	used := time.Time{}
	for _, name := range []string{".", scriptGitName, scriptGitName + "/index", scriptGitName + "/HEAD", scriptGitName + "/logs/HEAD", scriptGitName + "/" + scriptHistoryName} {
		if info, err := os.Lstat(filepath.Join(directory, filepath.FromSlash(name))); err == nil && info.Mode()&fs.ModeSymlink == 0 && used.Before(info.ModTime()) {
			used = info.ModTime()
		}
	}
	return used
}
