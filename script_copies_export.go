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
	"time"
)

const (
	// An export that is being made, and a copy that is being removed: folders beside the copies, which nobody works in.
	scriptCopyPartSuffix = ".part"
	scriptCopyGoneSuffix = ".gone"
)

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

// Removes a copy that may go, under another name first, so that no stop leaves a part of it in its place.
func removeScriptCopy(directory string) error {
	gone := strings.TrimSuffix(directory, scriptCopyGoneSuffix) + scriptCopyGoneSuffix
	if gone != directory {
		if err := os.RemoveAll(gone); err != nil {
			return err
		}
		if err := os.Rename(directory, gone); errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
	}
	return os.RemoveAll(gone)
}
