//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The export of a repository's history in the folder of a script's copies (script_files_copy.go), and when it may be removed.
// In the same place stands the clone of a repository that git writes, with commits and changes that can be nowhere else, and
// which of the two a repository has isn't always known: after a start its mode is unknown until something is pushed. So a folder
// is removed only where all that is in it shows that it is an export and holds nothing else. Everything else stays.
package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// An export that is being made, and a copy that is being removed: folders beside the copies, which nobody works in.
	scriptCopyPartSuffix = ".part"
	scriptCopyGoneSuffix = ".gone"
	// A copy that is looked at once more before it is removed, and one that has to stay while another stands in its place.
	scriptCopyAwaySuffix = ".away"
	scriptCopyKeptSuffix = ".kept"
)

// What removeScriptCopy says of a copy that something was added to after it was looked at.
var errScriptCopyStays = errors.New("something in the folder is only there")

// Which copies' folders a call has now. Two calls of one script would otherwise make the same export at once, each over the
// other's half.
var scriptCopyPlaces = &scriptCopyTurns{taken: map[string]chan struct{}{}}

// One call at a time for each folder.
type scriptCopyTurns struct {
	stateLock sync.Mutex
	// By the folder, what is closed once the call that has it is through.
	taken map[string]chan struct{}
}

// Has the folder until release is called. Where a call has it, wait is closed once that one is through.
func (self *scriptCopyTurns) try(directory string) (release func(), wait <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if done, ok := self.taken[directory]; ok {
		return nil, done
	}
	done := make(chan struct{})
	self.taken[directory] = done
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.taken, directory)
		close(done)
	}, nil
}

// try, after the calls that have the folder.
func (self *scriptCopyTurns) take(ctx context.Context, directory string) (release func(), err error) {
	for {
		release, wait := self.try(directory)
		if release != nil {
			return release, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
		}
	}
}

// Why a repository's history isn't made while something else stands in its folder.
const scriptCopyStaysText = "nothing was changed: the folder %s can hold work that is nowhere else, as a clone with commits that aren't pushed, so it stays as it is. Look at what is in it and move it away, then run this again"

// The refs that an export writes.
var scriptExportRefNames = []string{GitBranchPrefix + harnessEvsMainRef, evsExportNotesRef}

// Says in the export at directory which version of the repository it is and how many objects it was made with.
func writeScriptExportMark(directory string, version string) error {
	objects, err := scriptCopyObjects(directory)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, scriptGitName, scriptHistoryName), []byte(version+" "+strconv.Itoa(len(objects))), 0o600)
}

// The version that an export says it is, "" for a folder that says none, with its count of objects, "" for one that was made
// before they were counted, and when it was said.
func readScriptExportMark(directory string) (version string, objectCount string, at time.Time) {
	name := filepath.Join(directory, scriptGitName, scriptHistoryName)
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return "", "", time.Time{}
	}
	content, err := os.ReadFile(name)
	if err != nil {
		return "", "", time.Time{}
	}
	version, objectCount, _ = strings.Cut(string(content), " ")
	return version, objectCount, info.ModTime()
}

// Each file below a copy's .git/objects, by its folder's name and its own, which for an object are its oid, with when it was
// written.
func scriptCopyObjects(directory string) (map[string]time.Time, error) {
	objects := map[string]time.Time{}
	err := filepath.WalkDir(filepath.Join(directory, scriptGitName, "objects"), func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		objects[filepath.Base(filepath.Dir(name))+filepath.Base(name)] = info.ModTime()
		return nil
	})
	return objects, err
}

// Whether nothing stands at a copy's place, or an empty folder.
func isScriptCopyEmpty(directory string) bool {
	entries, err := os.ReadDir(directory)
	return errors.Is(err, fs.ErrNotExist) || err == nil && len(entries) == 0
}

// Whether a folder is an export that sidecar made and holds nothing else: no object was added, as a commit, a stash or a
// staged file adds one, no ref has a name of its own, and what each file beside .git has in it is one of the objects. What
// can't be read is no export.
func isScriptExportAlone(ctx context.Context, directory string) bool {
	version, objectCount, at := readScriptExportMark(directory)
	if version == "" {
		return false
	}
	objects, err := scriptCopyObjects(directory)
	if err != nil || objectCount != "" && objectCount != strconv.Itoa(len(objects)) {
		return false
	}
	if objectCount == "" {
		for _, written := range objects {
			if written.After(at) {
				return false
			}
		}
	}
	git := filepath.Join(directory, scriptGitName)
	packed, err := os.ReadFile(filepath.Join(git, "packed-refs"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	for line := range strings.Lines(string(packed)) {
		if _, name, _ := strings.Cut(strings.TrimSpace(line), " "); !strings.HasPrefix(line, "#") && !slices.Contains(scriptExportRefNames, name) {
			return false
		}
	}
	errOther := errors.New("not of the export")
	err = filepath.WalkDir(filepath.Join(git, "refs"), func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if ref, err := filepath.Rel(git, name); err != nil || !slices.Contains(scriptExportRefNames, filepath.ToSlash(ref)) {
			return errOther
		}
		return nil
	})
	if err != nil {
		return false
	}
	return filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		case name == git:
			return filepath.SkipDir
		case entry.IsDir():
			return nil
		}
		oid, err := scriptCopyFileOid(name, entry)
		if err != nil {
			return err
		}
		if _, ok := objects[hex.EncodeToString(oid[:])]; !ok {
			return errOther
		}
		return nil
	}) == nil
}

// What git calls the content of a file, or of a link where it leads.
func scriptCopyFileOid(name string, entry fs.DirEntry) (EvsGitOid, error) {
	if entry.Type()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(name)
		return gitBlobOid([]byte(filepath.ToSlash(target))), err
	}
	if !entry.Type().IsRegular() {
		return EvsGitOid{}, fs.ErrInvalid
	}
	file, err := os.Open(name)
	if err != nil {
		return EvsGitOid{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return EvsGitOid{}, err
	}
	return EvsGitBlobOid(file, info.Size())
}

// Whether a folder has the name of one that a stop left while it was being made or removed.
func isScriptCopyLeft(directory string) bool {
	return strings.HasSuffix(directory, scriptCopyPartSuffix) || strings.HasSuffix(directory, scriptCopyGoneSuffix)
}

// Removes a copy that mayGo says holds nothing of its own. A program can write into the folder after it was looked at, so it is
// moved out of its place first, where no path leads to it, and looked at once more: one that something was added to goes back, and
// errScriptCopyStays says so. It is deleted under a third name, so that no stop leaves a part of it for a copy. The caller has the
// folder's turn. What a program writes that has the folder open itself, between the second look and the end, goes with it.
func removeScriptCopy(directory string, mayGo func(directory string) bool) error {
	if isScriptCopyEmpty(directory) {
		if err := os.Remove(directory); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(errScriptCopyStays, err)
		}
		return nil
	}
	away, gone := directory+scriptCopyAwaySuffix, directory+scriptCopyGoneSuffix
	if err := errors.Join(os.RemoveAll(gone), os.Rename(directory, away)); err != nil {
		return err
	}
	if !mayGo(away) {
		return errors.Join(errScriptCopyStays, restoreScriptCopy(directory))
	}
	if err := os.Rename(away, gone); err != nil {
		return err
	}
	return os.RemoveAll(gone)
}

// Gives a copy its place back that was moved out of it to be looked at, as after a stop. Where something else stands there, it is
// kept beside that, under a name that nothing takes.
func restoreScriptCopy(directory string) error {
	away := directory + scriptCopyAwaySuffix
	if _, err := os.Lstat(away); err != nil {
		return nil
	}
	if isScriptCopyEmpty(directory) {
		if err := os.Remove(directory); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return os.Rename(away, directory)
	}
	for count := 1; ; count += 1 {
		kept := directory + "-" + strconv.Itoa(count) + scriptCopyKeptSuffix
		if _, err := os.Lstat(kept); errors.Is(err, fs.ErrNotExist) {
			return os.Rename(away, kept)
		} else if err != nil {
			return err
		}
	}
}
