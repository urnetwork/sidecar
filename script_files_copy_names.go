//go:build !ios_extension && !sidecar_http

// Where a script's change of a working copy lands (script_files_copy.go). Git's own folder there is changed by git alone, so a save
// refuses every name that git takes for it, on every system and at every depth, and every path that a link leads into it.
//
// A name is followed from the copy's folder one part at a time, and each folder on the way is held open. What is written, made or
// removed goes into the last of them by its handle, so that a link that takes a folder's place meanwhile isn't gone through.
package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// How many links are followed on the way to one file.
const scriptCopyLinkCount = 40

// Something took the place of a file or a folder while it was looked at.
var errScriptMoved = errors.New("something else took its place meanwhile")

// What is git's own in a working copy: the folder .git, or the one that a file of this name points to, and the one that this
// shares with other worktrees.
func scriptCopyGits(copied *os.Root) (gits []fs.FileInfo) {
	at := filepath.Join(copied.Name(), scriptGitName)
	for range 2 {
		info, err := os.Stat(at)
		if err != nil {
			break
		}
		gits = append(gits, info)
		if info.IsDir() {
			break
		}
		text, err := os.ReadFile(at)
		target, isPointer := strings.CutPrefix(strings.TrimSpace(string(text)), "gitdir:")
		if err != nil || !isPointer {
			break
		}
		at = scriptCopyPointed(copied.Name(), target)
	}
	if text, err := os.ReadFile(filepath.Join(at, "commondir")); err == nil {
		if info, err := os.Stat(scriptCopyPointed(at, string(text))); err == nil {
			gits = append(gits, info)
		}
	}
	return gits
}

// Where a path that git wrote down leads, from the folder that it was written for.
func scriptCopyPointed(folder string, target string) string {
	target = filepath.FromSlash(strings.TrimSpace(target))
	if filepath.IsAbs(target) {
		return target
	}
	return filepath.Join(folder, target)
}

// Whether a part of a path is a name that git takes for its own folder. Windows has two characters between the parts.
func scriptHasGitName(name string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == '\\' }), gitDotGitName)
}

// A name in a folder of a working copy that is held open.
type scriptCopyPlace struct {
	folder *os.Root
	name   string
}

// Closes the folder.
func (self *scriptCopyPlace) Close() error { return self.folder.Close() }

// Follows a name to its folder, errScriptGit for one of git's own. With writes its last part is followed too where it is a link, and
// with makes the folders that aren't there are made.
func scriptCopyFollow(copied *os.Root, gits []fs.FileInfo, name string, writes bool, makes bool) (place *scriptCopyPlace, err error) {
	if scriptHasGitName(name) {
		return nil, errScriptGit
	}
	top, err := copied.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	// from the copy's own to the one that the next part is in
	folders := []*os.Root{top}
	defer func() {
		for _, folder := range folders {
			if place == nil || folder != place.folder {
				folder.Close()
			}
		}
	}()
	refuse := func(at string, err error) error { return &fs.PathError{Op: "open", Path: at, Err: err} }
	rest, linkCount := strings.Split(filepath.ToSlash(name), "/"), 0
	for 0 < len(rest) {
		part, folder := rest[0], folders[len(folders)-1]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if len(folders) == 1 {
				return nil, refuse(name, fs.ErrPermission)
			}
			folder.Close()
			folders = folders[:len(folders)-1]
			continue
		}
		info, err := folder.Lstat(part)
		if err == nil && info.Mode()&fs.ModeSymlink != 0 && (writes || 0 < len(rest)) {
			target, err := folder.Readlink(part)
			if err != nil {
				return nil, err
			}
			if linkCount += 1; scriptCopyLinkCount < linkCount {
				return nil, refuse(name, syscall.ELOOP)
			}
			if scriptHasGitName(target) {
				return nil, errScriptGit
			}
			if filepath.IsAbs(target) {
				return nil, refuse(name, fs.ErrPermission)
			}
			rest = append(strings.Split(filepath.ToSlash(target), "/"), rest...)
			continue
		}
		if err == nil && slices.ContainsFunc(gits, func(git fs.FileInfo) bool { return os.SameFile(git, info) }) {
			return nil, errScriptGit
		}
		if len(rest) == 0 {
			return &scriptCopyPlace{folder: folder, name: part}, nil
		}
		if makes && errors.Is(err, fs.ErrNotExist) {
			if err = folder.Mkdir(part, 0o755); err == nil || errors.Is(err, fs.ErrExist) {
				info, err = folder.Lstat(part)
			}
		}
		if err != nil {
			return nil, err
		}
		next, err := scriptCopyEnter(folder, part, info)
		if err != nil {
			return nil, err
		}
		folders = append(folders, next)
	}
	// a link to a folder
	return &scriptCopyPlace{folder: folders[len(folders)-1], name: "."}, nil
}

// Opens a folder, which has to be the one that was looked at.
func scriptCopyEnter(folder *os.Root, name string, info fs.FileInfo) (*os.Root, error) {
	if !info.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: name, Err: syscall.ENOTDIR}
	}
	next, err := folder.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := next.Stat(".")
	if err == nil && !os.SameFile(info, opened) {
		err = errScriptMoved
	}
	if err != nil {
		next.Close()
		return nil, err
	}
	return next, nil
}

// Writes a whole file, and no other one that a link at its name leads to by now.
func (self *scriptCopyPlace) write(content []byte) (fs.FileInfo, error) {
	file, err := self.folder.OpenFile(self.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		file, err = self.folder.OpenFile(self.name, os.O_WRONLY, 0)
		if err == nil {
			opened, openedErr := file.Stat()
			standing, standingErr := self.folder.Lstat(self.name)
			if err = errors.Join(openedErr, standingErr); err == nil && !os.SameFile(opened, standing) {
				err = errScriptMoved
			}
			if err == nil {
				err = file.Truncate(0)
			}
			if err != nil {
				file.Close()
			}
		}
	}
	if err != nil {
		return nil, err
	}
	_, err = file.Write(content)
	if err = errors.Join(err, file.Close()); err != nil {
		return nil, err
	}
	return self.folder.Lstat(self.name)
}

// Removes a file, a link itself or an empty folder.
func scriptCopyRemoveAt(copied *os.Root, gits []fs.FileInfo, name string) error {
	place, err := scriptCopyFollow(copied, gits, name, false, false)
	if err != nil {
		return err
	}
	defer place.Close()
	return place.folder.Remove(place.name)
}

// A folder whose last file went goes too, as git has it.
func removeEmptyFolders(copied *os.Root, gits []fs.FileInfo, name string) {
	for name != "." && name != "/" && scriptCopyRemoveAt(copied, gits, name) == nil {
		name = path.Dir(name)
	}
}
