//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The working copies that scripts left behind (script_files_copy.go). A Git repository's copy can hold work that is nowhere
// else, so the monitor of open work looks at it as it looks at a folder of the person's (§36.7): what isn't pushed shows
// among their open threads. A copy that nobody used for ScriptSettings.CopyKeep goes, once nothing in it is only there. An
// export of a repository's history can always be made again, and goes once it is seen that it holds nothing else.
//
// What is only there is a commit, a stash, a changed or new file, and a file that git leaves out by a rule for itself, as a .env
// with this device's keys. What stands in a folder that is left out whole, as what a build made, can be made again. Before all of
// a device's state is deleted, the same is asked of every copy (ScriptCopiesAlone).
package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
		held, err := scriptCopyHeld(ctx, directory)
		return err == nil && len(held) == 0
	})
}

// What of a copy, or of a folder on the way to one, isn't known.
const scriptCopyUnread = "what can't be read"

// A script's working copy with what in it is nowhere else, in words.
type ScriptCopyAlone struct {
	Directory string
	Held      []string
}

// The working copies of scripts below a device's state that hold what is nowhere else, in the order of their folders. What can't
// be read counts as such, and so does a file that lies among the copies: sidecar writes none there.
func ScriptCopiesAlone(ctx context.Context, stateDirectory string) ([]*ScriptCopyAlone, error) {
	alone := []*ScriptCopyAlone{}
	copies := scriptCopyFolders(filepath.Join(stateDirectory, scriptCopiesName), 3, func(path string, what string) {
		alone = append(alone, &ScriptCopyAlone{Directory: path, Held: []string{what}})
	})
	for _, directory := range copies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if isScriptCopyLeft(directory) || isScriptCopyEmpty(directory) || isScriptExportAlone(ctx, directory) {
			continue
		}
		held, err := scriptCopyHeld(ctx, directory)
		if errors.Is(err, ErrGitNoRepository) {
			held = []string{"files that are in no repository"}
		} else if err != nil {
			held = []string{scriptCopyUnread}
		}
		if len(held) != 0 {
			alone = append(alone, &ScriptCopyAlone{Directory: directory, Held: held})
		}
	}
	slices.SortFunc(alone, func(a *ScriptCopyAlone, b *ScriptCopyAlone) int { return strings.Compare(a.Directory, b.Directory) })
	return alone, ctx.Err()
}

// The folders that lie levelCount levels below a folder, which may not be there. What else is met goes to found with what it is, in
// words: a folder that can't be read, and a file. A link is passed over, since what it leads to isn't deleted with it. The names are
// read and never taken for a pattern, as filepath.Glob takes those of the folders above, which is silent about both.
func scriptCopyFolders(folder string, levelCount int, found func(path string, what string)) []string {
	entries, err := os.ReadDir(folder)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		found(folder, scriptCopyUnread)
	}
	folders := []string{}
	for _, entry := range entries {
		path := filepath.Join(folder, entry.Name())
		switch {
		case entry.IsDir() && levelCount == 1:
			folders = append(folders, path)
		case entry.IsDir():
			folders = append(folders, scriptCopyFolders(path, levelCount-1, found)...)
		case entry.Type()&fs.ModeSymlink == 0:
			found(path, "a file that is in no repository")
		}
	}
	return folders
}

// What of a copy is nowhere else, in words, none for one that holds nothing of its own.
func scriptCopyHeld(ctx context.Context, directory string) ([]string, error) {
	since, held := int64(0), []string{}
	found, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: directory, AloneSince: &since})
	if err != nil {
		return nil, err
	}
	has := func(whats ...ThreadWhat) bool {
		return slices.ContainsFunc(found.Findings, func(finding *Thread) bool { return slices.Contains(whats, finding.What) })
	}
	if 0 < found.AloneCount || has(ThreadWhatUnpushed, ThreadWhatUnmerged, ThreadWhatWorktree) {
		held = append(held, "commits that aren't pushed")
	}
	if has(ThreadWhatStash) {
		held = append(held, "a stash")
	}
	if has(ThreadWhatUncommitted) {
		held = append(held, "changed or new files")
	}
	if len(held) == 0 && len(found.Findings) != 0 {
		held = append(held, "work that isn't finished")
	}
	left, err := scriptIgnoredAlone(ctx, directory)
	if err != nil {
		return nil, err
	}
	if left != "" {
		held = append(held, left+", which git leaves out")
	}
	return held, nil
}

// The first file of a repository's folder that git leaves out by a rule for the file itself, "" for none. One in a folder that is
// left out whole isn't looked at.
func scriptIgnoredAlone(ctx context.Context, directory string) (string, error) {
	settings := threadSettingsOr(nil).Scan
	view, err := openThreadGitFileSystem(directory, settings)
	if err != nil {
		return "", err
	}
	defer view.Close()
	repository, err := threadWorktreeRepository(view, settings.Git)
	if err != nil {
		return "", err
	}
	index, err := repository.worktree.ReadIndex()
	if err != nil {
		return "", err
	}
	tracked := map[string]bool{}
	for _, entry := range index.Entries {
		tracked[entry.Path] = true
	}
	ignore, err := NewGitIgnore(view, settings.Git, repository.worktree.habits.CaseFold)
	if err != nil {
		return "", err
	}
	left, errFound := "", errors.New("found")
	err = repository.worktree.Walk("", ignore, func(file *GitWorktreeFile) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !file.Ignored || file.Info.IsDir() || tracked[file.Path] {
			return nil
		}
		left = file.Path
		return errFound
	})
	if err != nil && !errors.Is(err, errFound) {
		return "", err
	}
	return left, nil
}

// Removes each copy below base, <caller>/<repo>, that was last used before then: an export that holds nothing else, and a
// clone where isDone says that nothing in it is only there.
func pruneScriptCopies(ctx context.Context, base string, before time.Time, isDone func(directory string) bool) {
	for _, directory := range scriptCopyFolders(base, 2, func(string, string) {}) {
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
