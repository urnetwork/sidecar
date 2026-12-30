package bash

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// A folder of this device's disk as a tree: a script's /tmp. The system's rooted folder keeps every name inside it, so
// no link and no .. leads out. Safe for concurrent use.
type LocalFiles struct {
	root *os.Root
}

// Opens the folder at directory. Close lets go of it.
func NewLocalFiles(directory string) (*LocalFiles, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	return &LocalFiles{root: root}, nil
}

func (self *LocalFiles) Close() error { return self.root.Close() }

// The name below the root, "." for the root itself.
func localName(name string) string {
	name = strings.TrimPrefix(name, "/")
	if name == "" {
		return "."
	}
	return filepath.FromSlash(name)
}

// A new file is the person's alone, whatever their umask: the folder may be one that all who use the computer share, and
// what a script puts there may have come from the network's private files.
func (self *LocalFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// a named pipe or a device would hold the script up, and is no file
	if info, err := self.root.Stat(localName(name)); err == nil && !info.Mode().IsRegular() && !info.IsDir() {
		return nil, pathError("open", name, ErrUnsupported)
	}
	file, err := self.root.OpenFile(localName(name), flag, 0o600)
	if err != nil {
		return nil, localError("open", name, err)
	}
	return &localFile{file: file, name: name}, nil
}

func (self *LocalFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	info, err := self.root.Stat(localName(name))
	return info, localError("stat", name, err)
}

func (self *LocalFiles) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	info, err := self.root.Lstat(localName(name))
	return plainLink(info), localError("lstat", name, err)
}

func (self *LocalFiles) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	directory, err := self.root.Open(localName(name))
	if err != nil {
		return nil, localError("open", name, err)
	}
	defer directory.Close()
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return nil, localError("readdir", name, err)
	}
	sortEntries(entries)
	for i, entry := range entries {
		if entry.Type()&fs.ModeSymlink != 0 {
			entries[i] = linkEntry{DirEntry: entry}
		}
	}
	return entries, nil
}

// A link as Linux tells of it, where it has no mode of its own. On a Mac it has the one that it was made with.
type linkInfo struct {
	fs.FileInfo
}

func (linkInfo) Mode() fs.FileMode { return fs.ModeSymlink | 0o777 }

func plainLink(info fs.FileInfo) fs.FileInfo {
	if info != nil && info.Mode()&fs.ModeSymlink != 0 {
		return linkInfo{FileInfo: info}
	}
	return info
}

type linkEntry struct {
	fs.DirEntry
}

func (self linkEntry) Info() (fs.FileInfo, error) {
	info, err := self.DirEntry.Info()
	return plainLink(info), err
}

func (self *LocalFiles) Mkdir(ctx context.Context, name string) error {
	return localError("mkdir", name, self.root.Mkdir(localName(name), 0o700))
}

func (self *LocalFiles) Remove(ctx context.Context, name string) error {
	return localError("remove", name, self.root.Remove(localName(name)))
}

func (self *LocalFiles) Rename(ctx context.Context, from string, to string) error {
	return localError("rename", from, self.root.Rename(localName(from), localName(to)))
}

// A target that is absolute in the script's tree would be another place on the disk, so it is refused.
func (self *LocalFiles) Symlink(ctx context.Context, target string, name string) error {
	// a link that leads out would be followed by the computer's other programs, though not here
	reached := path.Join(strings.TrimPrefix(path.Dir(name), "/"), target)
	if path.IsAbs(target) || reached == ".." || strings.HasPrefix(reached, "../") {
		return pathError("symlink", name, ErrUnsupported)
	}
	return localError("symlink", name, self.root.Symlink(filepath.FromSlash(target), localName(name)))
}

func (self *LocalFiles) Readlink(ctx context.Context, name string) (string, error) {
	target, err := self.root.Readlink(localName(name))
	return filepath.ToSlash(target), localError("readlink", name, err)
}

func (self *LocalFiles) SetTime(ctx context.Context, name string, changed time.Time) error {
	return localError("chtimes", name, self.root.Chtimes(localName(name), changed, changed))
}

func (self *LocalFiles) SetMode(ctx context.Context, name string, mode fs.FileMode) error {
	return localError("chmod", name, self.root.Chmod(localName(name), mode&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky)))
}

func (self *LocalFiles) Link(ctx context.Context, from string, to string) error {
	return localError("link", to, self.root.Link(localName(from), localName(to)))
}

// The system's rooted folder has no way to do this.
func (self *LocalFiles) SetLinkTime(ctx context.Context, name string, changed time.Time) error {
	return pathError("chtimes", name, ErrUnsupported)
}

func (self *LocalFiles) Space(ctx context.Context, name string) (total int64, free int64, err error) {
	total, free, err = diskSpace(self.root)
	return total, free, localError("stat", name, err)
}

// The error under the script's own name for the file, never the disk's. A name that leads out of the root is none.
func localError(operation string, name string, err error) error {
	if err == nil {
		return nil
	}
	err = systemError(err)
	if inner := (*fs.PathError)(nil); errors.As(err, &inner) {
		err = inner.Err
	} else if inner := (*os.LinkError)(nil); errors.As(err, &inner) {
		err = inner.Err
	}
	if strings.Contains(err.Error(), "escapes") {
		err = fs.ErrNotExist
	}
	return pathError(operation, name, err)
}

// An open file whose errors name it as the script does.
type localFile struct {
	file *os.File
	name string
}

func (self *localFile) Read(buffer []byte) (int, error) {
	count, err := self.file.Read(buffer)
	if err == nil || err == io.EOF {
		return count, err
	}
	return count, localError("read", self.name, err)
}

func (self *localFile) Write(data []byte) (int, error) {
	count, err := self.file.Write(data)
	return count, localError("write", self.name, err)
}

func (self *localFile) Close() error {
	return localError("close", self.name, self.file.Close())
}
