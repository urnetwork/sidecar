package bash

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

// Several files as one tree, each below a folder of the root: /evs, /mail and /tmp. The root holds those folders and
// nothing else, and nothing can be made or taken away there. Safe for concurrent use where its parts are.
type TreeFiles struct {
	settings  *Settings
	nameFiles map[string]Files
	started   time.Time
}

// nameFiles has each part by its folder's name, without slashes.
func NewTreeFiles(settings *Settings, nameFiles map[string]Files, now func() time.Time) *TreeFiles {
	for _, files := range nameFiles {
		if memory, ok := files.(*MemoryFiles); ok {
			memory.setPart()
		}
	}
	return &TreeFiles{settings: settings, nameFiles: nameFiles, started: now()}
}

// Each part's files as one command sees them.
func (self *TreeFiles) ForCommand() (files Files, save func(ctx context.Context) error) {
	seen, saves := &TreeFiles{settings: self.settings, nameFiles: map[string]Files{}, started: self.started}, []func(ctx context.Context) error{}
	for name, part := range self.nameFiles {
		seen.nameFiles[name] = part
		if inner, ok := part.(CommandFiles); ok {
			partFiles, savePart := inner.ForCommand()
			seen.nameFiles[name] = partFiles
			saves = append(saves, func(ctx context.Context) error { return below("/"+name, savePart(ctx)) })
		}
	}
	return seen, func(ctx context.Context) error {
		errs := []error{}
		for _, save := range saves {
			errs = append(errs, separateErrors(save(ctx))...)
		}
		return errors.Join(errs...)
	}
}

// Errors of a part under the names they have in the tree.
func below(folder string, err error) error {
	errs := []error{}
	for _, err := range separateErrors(err) {
		if inner := (*fs.PathError)(nil); errors.As(err, &inner) {
			err = pathError(inner.Op, path.Join(folder, inner.Path), inner.Err)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// The part a name is in and its name there. ok is false for the root, and for a name in none.
func (self *TreeFiles) part(name string) (files Files, inner string, ok bool) {
	first, rest, _ := strings.Cut(strings.TrimPrefix(name, "/"), "/")
	files, ok = self.nameFiles[first]
	return files, "/" + rest, ok
}

// Runs an act on the part a name is in, with the error under the whole name. A part follows its own links and no link
// out of itself, so what it doesn't find is looked for once more with every link followed through the whole tree. follow
// says whether the act takes what the last name leads to.
func (self *TreeFiles) on(ctx context.Context, operation string, name string, follow bool, act func(files Files, inner string) error) error {
	err := self.direct(operation, name, act)
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if resolved := self.resolve(ctx, name, follow); resolved != name {
		err := self.direct(operation, resolved, act)
		if pathErr := (*fs.PathError)(nil); errors.As(err, &pathErr) {
			return pathError(operation, name, pathErr.Err)
		}
		return err
	}
	return err
}

func (self *TreeFiles) direct(operation string, name string, act func(files Files, inner string) error) error {
	files, inner, ok := self.part(name)
	if !ok {
		if name == "/" {
			return pathError(operation, name, ErrIsDirectory)
		}
		if operation == "open" || operation == "stat" || strings.Contains(strings.TrimPrefix(name, "/"), "/") {
			return pathError(operation, name, fs.ErrNotExist)
		}
		// nothing is made beside the parts
		return pathError(operation, name, fs.ErrPermission)
	}
	return act(files, inner)
}

// A name with the links on its way followed, as far as the tree has it.
func (self *TreeFiles) resolve(ctx context.Context, name string, follow bool) string {
	resolved, rest := "/", strings.Split(strings.TrimPrefix(name, "/"), "/")
	for links := 0; 0 < len(rest); {
		next := path.Join(resolved, rest[0])
		rest = rest[1:]
		if len(rest) == 0 && !follow {
			return next
		}
		files, inner, ok := self.part(next)
		if !ok {
			return path.Join(append([]string{next}, rest...)...)
		}
		target, err := files.Readlink(ctx, inner)
		if err != nil {
			// no link, or nothing there, which the act says
			resolved = next
			continue
		}
		if links += 1; self.settings.LinkCount < links {
			return name
		}
		if !path.IsAbs(target) {
			target = path.Join(resolved, target)
		}
		resolved, rest = "/", append(strings.Split(strings.TrimPrefix(path.Clean(target), "/"), "/"), rest...)
	}
	return resolved
}

func (self *TreeFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	var file File
	operation := "open"
	if flag&os.O_CREATE != 0 {
		operation = "create"
	}
	err := self.on(ctx, operation, name, flag&os.O_EXCL == 0, func(files Files, inner string) (err error) {
		file, err = files.Open(ctx, inner, flag)
		return err
	})
	return file, err
}

func (self *TreeFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	return self.info(ctx, name, true, func(files Files, inner string) (fs.FileInfo, error) { return files.Stat(ctx, inner) })
}

func (self *TreeFiles) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	return self.info(ctx, name, false, func(files Files, inner string) (fs.FileInfo, error) { return files.Lstat(ctx, inner) })
}

func (self *TreeFiles) info(ctx context.Context, name string, follow bool, ask func(files Files, inner string) (fs.FileInfo, error)) (fs.FileInfo, error) {
	if name == "/" {
		return self.folder("/"), nil
	}
	var info fs.FileInfo
	err := self.on(ctx, "stat", name, follow, func(files Files, inner string) (err error) {
		info, err = ask(files, inner)
		if err == nil && inner == "/" {
			root := &Info{EntryName: path.Base(name), FileMode: info.Mode(), Changed: info.ModTime()}
			if names, ok := fileNames(info); ok {
				root.names = func() FileNames { return names }
			}
			info = root
		}
		return err
	})
	return info, err
}

func (self *TreeFiles) folder(name string) fs.FileInfo {
	return &Info{EntryName: name, FileMode: fs.ModeDir | 0o555, Changed: self.started, names: func() FileNames {
		return FileNames{Count: 2 + len(self.nameFiles), Device: self, Number: 1}
	}}
}

func (self *TreeFiles) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if name == "/" {
		entries := []fs.DirEntry{}
		for part := range self.nameFiles {
			entries = append(entries, fs.FileInfoToDirEntry(self.folder(part)))
		}
		sortEntries(entries)
		return entries, nil
	}
	var entries []fs.DirEntry
	err := self.on(ctx, "open", name, true, func(files Files, inner string) (err error) {
		entries, err = files.ReadDir(ctx, inner)
		return err
	})
	return entries, err
}

func (self *TreeFiles) Mkdir(ctx context.Context, name string) error {
	return self.on(ctx, "mkdir", name, false, func(files Files, inner string) error {
		if inner == "/" {
			return pathError("mkdir", name, fs.ErrExist)
		}
		return files.Mkdir(ctx, inner)
	})
}

func (self *TreeFiles) Remove(ctx context.Context, name string) error {
	return self.on(ctx, "remove", name, false, func(files Files, inner string) error {
		if inner == "/" {
			return pathError("remove", name, fs.ErrPermission)
		}
		return files.Remove(ctx, inner)
	})
}

func (self *TreeFiles) Rename(ctx context.Context, from string, to string) error {
	rename := func(from string, to string) error {
		return self.direct("rename", from, func(files Files, inner string) error {
			target, innerTarget, ok := self.part(to)
			switch {
			case !ok:
				// it is in no part, so that this answers why and does nothing
				return self.direct("rename", to, nil)
			case inner == "/" || innerTarget == "/":
				return pathError("rename", from, fs.ErrPermission)
			case target != files:
				return pathError("rename", from, ErrCrossDevice)
			}
			return files.Rename(ctx, inner, innerTarget)
		})
	}
	err := rename(from, to)
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	resolvedFrom, resolvedTo := self.resolve(ctx, from, false), self.resolve(ctx, to, false)
	if resolvedFrom == from && resolvedTo == to {
		return err
	}
	return rename(resolvedFrom, resolvedTo)
}

func (self *TreeFiles) Symlink(ctx context.Context, target string, name string) error {
	return self.on(ctx, "symlink", name, false, func(files Files, inner string) error {
		err := files.Symlink(ctx, target, inner)
		// a part may be a folder of the computer, where a whole name would mean another file to the computer's programs
		if part, innerTarget, ok := self.part(path.Clean(target)); errors.Is(err, ErrUnsupported) && path.IsAbs(target) && ok && part == files {
			return files.Symlink(ctx, relativeName(path.Dir(inner), innerTarget), inner)
		}
		return err
	})
}

func (self *TreeFiles) Readlink(ctx context.Context, name string) (string, error) {
	var target string
	err := self.on(ctx, "readlink", name, false, func(files Files, inner string) (err error) {
		target, err = files.Readlink(ctx, inner)
		return err
	})
	return target, err
}

func (self *TreeFiles) Reason(ctx context.Context, name string) error {
	files, inner, _ := self.part(name)
	if part, ok := files.(ReasonFiles); ok {
		return part.Reason(ctx, inner)
	}
	return nil
}

func (self *TreeFiles) SetTime(ctx context.Context, name string, changed time.Time) error {
	return self.on(ctx, "chtimes", name, true, func(files Files, inner string) error { return files.SetTime(ctx, inner, changed) })
}

// Runs an act on the part a name is in, where that keeps its files as a disk does.
func (self *TreeFiles) onDisk(ctx context.Context, operation string, name string, follow bool, act func(files DiskFiles, inner string) error) error {
	return self.on(ctx, operation, name, follow, func(files Files, inner string) error {
		disk, ok := files.(DiskFiles)
		if !ok {
			return pathError(operation, name, ErrUnsupported)
		}
		return act(disk, inner)
	})
}

func (self *TreeFiles) SetMode(ctx context.Context, name string, mode fs.FileMode) error {
	return self.onDisk(ctx, "chmod", name, true, func(files DiskFiles, inner string) error {
		if inner == "/" {
			return pathError("chmod", name, ErrNotPermitted)
		}
		return files.SetMode(ctx, inner, mode)
	})
}

func (self *TreeFiles) Link(ctx context.Context, from string, to string) error {
	return self.onDisk(ctx, "link", from, false, func(files DiskFiles, inner string) error {
		return self.on(ctx, "link", to, false, func(target Files, innerTarget string) error {
			if target != Files(files) {
				return pathError("link", to, ErrCrossDevice)
			}
			return files.Link(ctx, inner, innerTarget)
		})
	})
}

func (self *TreeFiles) SetLinkTime(ctx context.Context, name string, changed time.Time) error {
	return self.onDisk(ctx, "chtimes", name, false, func(files DiskFiles, inner string) error {
		return files.SetLinkTime(ctx, inner, changed)
	})
}

func (self *TreeFiles) Space(ctx context.Context, name string) (total int64, free int64, err error) {
	err = self.onDisk(ctx, "stat", name, true, func(files DiskFiles, inner string) (err error) {
		total, free, err = files.Space(ctx, inner)
		return err
	})
	return total, free, err
}

// The folder that a name's files are all below, as a disk is below the folder it is mounted at: /evs or /tmp.
func (self *TreeFiles) mount(ctx context.Context, name string) string {
	first, _, _ := strings.Cut(strings.TrimPrefix(self.resolve(ctx, name, true), "/"), "/")
	return "/" + first
}

func (self *TreeFiles) mounts() []string {
	folders := []string{}
	for name := range self.nameFiles {
		folders = append(folders, "/"+name)
	}
	slices.Sort(folders)
	return folders
}
